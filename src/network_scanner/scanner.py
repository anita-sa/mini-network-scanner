from __future__ import annotations

import csv
import ipaddress
import json
import logging
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

from scapy.all import ARP, Ether, conf, srp

logger = logging.getLogger(__name__)

DEFAULT_PORTS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

PROBES: dict[int, bytes] = {
    80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    8443: b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
}


@dataclass(frozen=True)
class PortResult:
    port: int
    service: str
    state: str = "open"
    banner: str = ""


@dataclass
class HostResult:
    ip: str
    mac: str
    hostname: str
    open_ports: list[PortResult]


def validate_network(value: str) -> str:
    network = ipaddress.ip_network(value, strict=False)
    if network.version != 4:
        raise ValueError("Only IPv4 networks are supported.")
    if network.num_addresses > 4096:
        raise ValueError("Network is too large; use a /20 or smaller range.")
    return str(network)


def parse_ports(value: str) -> dict[int, str]:
    result: dict[int, str] = {}
    for raw in value.split(","):
        raw = raw.strip()
        if not raw:
            continue
        try:
            port = int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid port: {raw}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"Port out of range: {port}")
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"
        result[port] = service

    if not result:
        raise ValueError("At least one port is required.")
    return result


class NetworkScanner:
    """ARP discovery + concurrent TCP common-port scanning."""

    def __init__(
        self,
        network: str,
        timeout: float = 1.0,
        workers: int = 32,
        grab_banners: bool = True,
        ports: Optional[dict[int, str]] = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be greater than 0")
        if not 1 <= workers <= 256:
            raise ValueError("workers must be between 1 and 256")

        self.network = validate_network(network)
        self.timeout = timeout
        self.workers = workers
        self.grab_banners = grab_banners
        self.ports = ports or DEFAULT_PORTS.copy()

    @staticmethod
    def detect_network() -> str:
        """Best-effort detection of the active IPv4 network."""
        try:
            _, source_ip, _ = conf.route.route("0.0.0.0")
            if source_ip and source_ip != "0.0.0.0":
                return str(ipaddress.ip_network(f"{source_ip}/24", strict=False))
        except Exception as exc:
            logger.debug("Automatic network detection failed: %s", exc)
        raise RuntimeError(
            "Could not detect the local network. Use --network explicitly."
        )

    @staticmethod
    def resolve_hostname(ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return "Unknown"

    def discover_hosts(self) -> list[dict[str, str]]:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.network)
        logger.info("Discovering hosts on %s", self.network)

        try:
            answered, _ = srp(
                packet, timeout=self.timeout, retry=1, verbose=False
            )
        except PermissionError as exc:
            raise PermissionError(
                "ARP discovery requires Administrator/root privileges."
            ) from exc

        hosts = [
            {
                "ip": received.psrc,
                "mac": received.hwsrc,
                "hostname": self.resolve_hostname(received.psrc),
            }
            for _, received in answered
        ]
        return sorted(hosts, key=lambda h: ipaddress.ip_address(h["ip"]))

    def grab_banner(self, target: str, port: int) -> str:
        probe = PROBES.get(port, b"")
        try:
            with socket.create_connection((target, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                if probe:
                    sock.sendall(probe)
                data = sock.recv(1024)

            text = data.decode("utf-8", errors="replace")
            text = "".join(c for c in text if c.isprintable() or c in "\r\n\t")
            return " ".join(text.split())[:160] or "No banner"
        except socket.timeout:
            return "Timeout"
        except (ConnectionResetError, BrokenPipeError):
            return "Connection reset"
        except OSError:
            return "Unavailable"

    def scan_port(
        self, target: str, port: int, service: str
    ) -> Optional[PortResult]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                if sock.connect_ex((target, port)) != 0:
                    return None
        except OSError:
            return None

        banner = self.grab_banner(target, port) if self.grab_banners else ""
        return PortResult(port=port, service=service, banner=banner)

    def scan_host(self, host: dict[str, str]) -> HostResult:
        results: list[PortResult] = []

        with ThreadPoolExecutor(max_workers=self.workers) as executor:
            futures = {
                executor.submit(
                    self.scan_port, host["ip"], port, service
                ): port
                for port, service in self.ports.items()
            }

            for future in as_completed(futures):
                try:
                    result = future.result()
                except Exception:
                    logger.debug("Port scan task failed", exc_info=True)
                    continue
                if result:
                    results.append(result)

        results.sort(key=lambda item: item.port)
        return HostResult(
            ip=host["ip"],
            mac=host["mac"],
            hostname=host["hostname"],
            open_ports=results,
        )

    def scan(self) -> dict:
        started = datetime.now(timezone.utc)
        hosts = self.discover_hosts()
        results = [self.scan_host(host) for host in hosts]
        finished = datetime.now(timezone.utc)

        return {
            "scanner": "mini-network-scanner",
            "version": "2.1.0",
            "network": self.network,
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "duration_seconds": round(
                (finished - started).total_seconds(), 3
            ),
            "total_hosts": len(results),
            "hosts": [
                {
                    **asdict(host),
                    "open_ports": [asdict(port) for port in host.open_ports],
                }
                for host in results
            ],
        }


def save_json(results: dict, filename: str) -> None:
    Path(filename).write_text(
        json.dumps(results, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def save_csv(results: dict, filename: str) -> None:
    with Path(filename).open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(
            ["IP", "MAC", "Hostname", "Port", "Service", "State", "Banner"]
        )
        for host in results.get("hosts", []):
            if host["open_ports"]:
                for port in host["open_ports"]:
                    writer.writerow([
                        host["ip"], host["mac"], host["hostname"],
                        port["port"], port["service"],
                        port["state"], port["banner"],
                    ])
            else:
                writer.writerow(
                    [host["ip"], host["mac"], host["hostname"], "", "", "", ""]
                )
