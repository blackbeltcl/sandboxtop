#!/usr/bin/env python3
"""User-space Linux system and network monitor for restricted hosting shells."""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import ipaddress
import json
import os
import pwd
import resource
import socket
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


VERSION = "2.1.0-ultimate"
TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}


@dataclasses.dataclass(frozen=True)
class MemoryStats:
    total: int = 0
    available: int = 0
    used: int = 0
    swap_total: int = 0
    swap_used: int = 0


@dataclasses.dataclass(frozen=True)
class InterfaceStats:
    name: str
    rx_bytes: int
    tx_bytes: int
    rx_rate: float
    tx_rate: float
    rx_packets_rate: float
    tx_packets_rate: float
    rx_drop_rate: float
    tx_drop_rate: float
    rx_errors: int
    tx_errors: int


@dataclasses.dataclass(frozen=True)
class ProcessStats:
    pid: int
    user: str
    state: str
    cpu_percent: float
    memory_percent: float
    rss_bytes: int
    connections: int
    command: str


@dataclasses.dataclass(frozen=True)
class Connection:
    protocol: str
    local: str
    remote: str
    state: str
    uid: int
    inode: str
    pid: Optional[int] = None
    process: str = "-"


@dataclasses.dataclass(frozen=True)
class SSHSession:
    client_address: str
    client_port: int
    server_address: str
    server_port: int


@dataclasses.dataclass(frozen=True)
class PressureStats:
    cpu_some: float = 0.0
    memory_some: float = 0.0
    memory_full: float = 0.0
    io_some: float = 0.0
    io_full: float = 0.0


@dataclasses.dataclass(frozen=True)
class ProtocolStats:
    tcp_in_rate: float = 0.0
    tcp_out_rate: float = 0.0
    tcp_retrans_rate: float = 0.0
    udp_in_rate: float = 0.0
    udp_out_rate: float = 0.0
    tcp_attempt_fail_rate: float = 0.0
    tcp_reset_rate: float = 0.0
    tcp_timeout_rate: float = 0.0
    listen_drop_rate: float = 0.0
    softnet_drop_rate: float = 0.0
    softnet_squeeze_rate: float = 0.0


@dataclasses.dataclass(frozen=True)
class SocketStats:
    used: int = 0
    tcp_in_use: int = 0
    tcp_orphan: int = 0
    tcp_time_wait: int = 0
    udp_in_use: int = 0


@dataclasses.dataclass(frozen=True)
class FilesystemStats:
    path: str
    total: int
    used: int
    available: int
    inodes_total: int
    inodes_used: int
    inodes_available: int


@dataclasses.dataclass(frozen=True)
class RuntimeStats:
    pid_namespace_isolated: bool
    visible_processes: int
    open_files: int
    open_files_limit: Optional[int]


@dataclasses.dataclass(frozen=True)
class Snapshot:
    timestamp: float
    hostname: str
    username: str
    uptime: float
    load: Tuple[float, float, float]
    cpu_percent: float
    cpu_iowait_percent: float
    cpu_steal_percent: float
    cpu_count: int
    memory: MemoryStats
    interfaces: Tuple[InterfaceStats, ...]
    processes: Tuple[ProcessStats, ...]
    connections: Tuple[Connection, ...]
    ssh_session: Optional[SSHSession]
    pressure: PressureStats
    protocols: ProtocolStats
    sockets: SocketStats
    filesystem: FilesystemStats
    runtime: RuntimeStats
    warnings: Tuple[str, ...]


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def human_bytes(value: float) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    size = float(max(value, 0))
    for unit in units:
        if size < 1024.0 or unit == units[-1]:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} PiB"


def human_duration(seconds: float) -> str:
    total = max(int(seconds), 0)
    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def percent(part: float, total: float) -> float:
    return min(max((part / total * 100.0) if total else 0.0, 0.0), 100.0)


def sanitize_text(value: str) -> str:
    return "".join(character if character.isprintable() else "?" for character in value)


class ProcCollector:
    """Collects metrics available through Linux procfs without privileges."""

    def __init__(
        self,
        proc_root: Path = Path("/proc"),
        environment: Optional[Mapping[str, str]] = None,
        home_path: Optional[Path] = None,
    ) -> None:
        self.proc_root = proc_root
        self.environment = environment if environment is not None else os.environ
        self.home_path = home_path if home_path is not None else Path.home()
        self.clock_ticks = int(os.sysconf("SC_CLK_TCK"))
        self.page_size = int(os.sysconf("SC_PAGE_SIZE"))
        self.cpu_count = max(os.cpu_count() or 1, 1)
        self.uid = os.getuid()
        self._last_cpu: Optional[Tuple[int, int, int, int]] = None
        self._last_network: Dict[str, Tuple[int, ...]] = {}
        self._last_process_ticks: Dict[int, int] = {}
        self._last_sample_time: Optional[float] = None
        self._uid_names: Dict[int, str] = {}
        self._last_protocols: Dict[str, int] = {}

    def available(self) -> bool:
        return (self.proc_root / "stat").is_file() and (
            self.proc_root / "meminfo"
        ).is_file()

    def _cpu(self) -> Tuple[float, float, float]:
        first = read_text(self.proc_root / "stat").splitlines()[0].split()
        values = [int(value) for value in first[1:]]
        iowait = values[4] if len(values) > 4 else 0
        steal = values[7] if len(values) > 7 else 0
        idle = values[3] + iowait
        total = sum(values)
        usage = iowait_percent = steal_percent = 0.0
        if self._last_cpu is not None:
            total_delta = total - self._last_cpu[0]
            idle_delta = idle - self._last_cpu[1]
            usage = percent(total_delta - idle_delta, total_delta)
            iowait_percent = percent(iowait - self._last_cpu[2], total_delta)
            steal_percent = percent(steal - self._last_cpu[3], total_delta)
        self._last_cpu = (total, idle, iowait, steal)
        return usage, iowait_percent, steal_percent

    def _memory(self) -> MemoryStats:
        values: Dict[str, int] = {}
        for line in read_text(self.proc_root / "meminfo").splitlines():
            key, _, raw = line.partition(":")
            fields = raw.split()
            if fields:
                values[key] = int(fields[0]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get(
            "MemAvailable",
            values.get("MemFree", 0)
            + values.get("Buffers", 0)
            + values.get("Cached", 0),
        )
        swap_total = values.get("SwapTotal", 0)
        swap_free = values.get("SwapFree", 0)
        return MemoryStats(
            total=total,
            available=available,
            used=max(total - available, 0),
            swap_total=swap_total,
            swap_used=max(swap_total - swap_free, 0),
        )

    def _uptime(self) -> float:
        return float(read_text(self.proc_root / "uptime").split()[0])

    def _load(self) -> Tuple[float, float, float]:
        fields = read_text(self.proc_root / "loadavg").split()
        return float(fields[0]), float(fields[1]), float(fields[2])

    def _network(self, elapsed: float) -> Tuple[InterfaceStats, ...]:
        current: Dict[str, Tuple[int, ...]] = {}
        interfaces: List[InterfaceStats] = []
        lines = read_text(self.proc_root / "net" / "dev").splitlines()[2:]
        for line in lines:
            name, _, values_text = line.partition(":")
            fields = values_text.split()
            if len(fields) < 16:
                continue
            interface = name.strip()
            rx_bytes, tx_bytes = int(fields[0]), int(fields[8])
            rx_packets, tx_packets = int(fields[1]), int(fields[9])
            rx_errors, tx_errors = int(fields[2]), int(fields[10])
            rx_drops, tx_drops = int(fields[3]), int(fields[11])
            current[interface] = (
                rx_bytes,
                tx_bytes,
                rx_packets,
                tx_packets,
                rx_drops,
                tx_drops,
                rx_errors,
                tx_errors,
            )
            previous = self._last_network.get(interface)
            rx_rate = tx_rate = 0.0
            rx_packets_rate = tx_packets_rate = 0.0
            rx_drop_rate = tx_drop_rate = 0.0
            if previous is not None and elapsed > 0:
                rx_rate = max(rx_bytes - previous[0], 0) / elapsed
                tx_rate = max(tx_bytes - previous[1], 0) / elapsed
                rx_packets_rate = max(rx_packets - previous[2], 0) / elapsed
                tx_packets_rate = max(tx_packets - previous[3], 0) / elapsed
                rx_drop_rate = max(rx_drops - previous[4], 0) / elapsed
                tx_drop_rate = max(tx_drops - previous[5], 0) / elapsed
            interfaces.append(
                InterfaceStats(
                    name=interface,
                    rx_bytes=rx_bytes,
                    tx_bytes=tx_bytes,
                    rx_rate=rx_rate,
                    tx_rate=tx_rate,
                    rx_packets_rate=rx_packets_rate,
                    tx_packets_rate=tx_packets_rate,
                    rx_drop_rate=rx_drop_rate,
                    tx_drop_rate=tx_drop_rate,
                    rx_errors=rx_errors,
                    tx_errors=tx_errors,
                )
            )
        self._last_network = current
        return tuple(sorted(interfaces, key=lambda item: item.rx_rate + item.tx_rate, reverse=True))

    def _uid_name(self, uid: int) -> str:
        if uid in self._uid_names:
            return self._uid_names[uid]
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            name = str(uid)
        self._uid_names[uid] = name
        return name

    def _read_process(
        self, pid: int, elapsed: float, memory_total: int
    ) -> Optional[Tuple[ProcessStats, int]]:
        process_dir = self.proc_root / str(pid)
        try:
            stat_text = read_text(process_dir / "stat")
            closing = stat_text.rfind(")")
            if closing < 0:
                return None
            comm = stat_text[stat_text.find("(") + 1 : closing]
            fields = stat_text[closing + 2 :].split()
            state = fields[0]
            ticks = int(fields[11]) + int(fields[12])
            rss = max(int(fields[21]), 0) * self.page_size
            uid = process_dir.stat().st_uid
            if uid != self.uid:
                return None
            try:
                cmdline = (process_dir / "cmdline").read_bytes()
                command = " ".join(
                    part.decode("utf-8", errors="replace")
                    for part in cmdline.rstrip(b"\0").split(b"\0")
                )
            except (OSError, PermissionError):
                command = comm
            if not command:
                command = f"[{comm}]"
            command = sanitize_text(command)
        except (OSError, ValueError, IndexError):
            return None

        previous = self._last_process_ticks.get(pid)
        cpu = 0.0
        if previous is not None and elapsed > 0:
            cpu = max(ticks - previous, 0) / self.clock_ticks / elapsed * 100.0
        return (
            ProcessStats(
                pid=pid,
                user=self._uid_name(uid),
                state=state,
                cpu_percent=cpu,
                memory_percent=percent(rss, memory_total),
                rss_bytes=rss,
                connections=0,
                command=command,
            ),
            ticks,
        )

    def _processes(
        self, elapsed: float, memory_total: int
    ) -> Tuple[List[ProcessStats], Dict[int, int]]:
        processes: List[ProcessStats] = []
        ticks: Dict[int, int] = {}
        for entry in self.proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            result = self._read_process(pid, elapsed, memory_total)
            if result is None:
                continue
            process, process_ticks = result
            processes.append(process)
            ticks[pid] = process_ticks
        self._last_process_ticks = ticks
        return processes, ticks

    @staticmethod
    def _decode_address(raw: str, ipv6: bool) -> str:
        address_hex, port_hex = raw.split(":")
        port = int(port_hex, 16)
        packed = bytes.fromhex(address_hex)
        if ipv6:
            packed = b"".join(
                packed[offset : offset + 4][::-1] for offset in range(0, 16, 4)
            )
            address = str(ipaddress.IPv6Address(packed))
            return f"[{address}]:{port}"
        address = str(ipaddress.IPv4Address(packed[::-1]))
        return f"{address}:{port}"

    def _socket_owners(
        self, processes: Iterable[ProcessStats]
    ) -> Dict[str, Tuple[int, str]]:
        owners: Dict[str, Tuple[int, str]] = {}
        for process in processes:
            fd_dir = self.proc_root / str(process.pid) / "fd"
            try:
                descriptors = list(fd_dir.iterdir())
            except (OSError, PermissionError):
                continue
            for descriptor in descriptors:
                try:
                    target = os.readlink(descriptor)
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]"):
                    owners[target[8:-1]] = (process.pid, process.command)
        return owners

    def _connections(
        self, processes: Iterable[ProcessStats]
    ) -> Tuple[Connection, ...]:
        owners = self._socket_owners(processes)
        connections: List[Connection] = []
        files = (
            ("tcp", False, True),
            ("tcp6", True, True),
            ("udp", False, False),
            ("udp6", True, False),
        )
        for filename, ipv6, is_tcp in files:
            path = self.proc_root / "net" / filename
            try:
                lines = read_text(path).splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                fields = line.split()
                if len(fields) < 10:
                    continue
                try:
                    inode = fields[9]
                    uid = int(fields[7])
                    if uid != self.uid:
                        continue
                    owner = owners.get(inode)
                    state = TCP_STATES.get(fields[3], fields[3]) if is_tcp else "UDP"
                    connections.append(
                        Connection(
                            protocol=filename.upper(),
                            local=self._decode_address(fields[1], ipv6),
                            remote=self._decode_address(fields[2], ipv6),
                            state=state,
                            uid=uid,
                            inode=inode,
                            pid=owner[0] if owner else None,
                            process=owner[1] if owner else "-",
                        )
                    )
                except (ValueError, IndexError):
                    continue
        return tuple(connections)

    def _ssh_session(self) -> Optional[SSHSession]:
        fields = self.environment.get("SSH_CONNECTION", "").split()
        if len(fields) != 4:
            return None
        try:
            return SSHSession(
                client_address=sanitize_text(fields[0]),
                client_port=int(fields[1]),
                server_address=sanitize_text(fields[2]),
                server_port=int(fields[3]),
            )
        except ValueError:
            return None

    def _pressure_values(self, name: str) -> Tuple[float, float]:
        path = self.proc_root / "pressure" / name
        some = full = 0.0
        try:
            lines = read_text(path).splitlines()
        except OSError:
            return some, full
        for line in lines:
            fields = line.split()
            if not fields:
                continue
            values = {
                key: value
                for field in fields[1:]
                if "=" in field
                for key, value in (field.split("=", 1),)
            }
            try:
                average = float(values.get("avg10", "0"))
            except ValueError:
                average = 0.0
            if fields[0] == "some":
                some = average
            elif fields[0] == "full":
                full = average
        return some, full

    def _pressure(self) -> PressureStats:
        cpu_some, _ = self._pressure_values("cpu")
        memory_some, memory_full = self._pressure_values("memory")
        io_some, io_full = self._pressure_values("io")
        return PressureStats(
            cpu_some=cpu_some,
            memory_some=memory_some,
            memory_full=memory_full,
            io_some=io_some,
            io_full=io_full,
        )

    def _paired_counters(self, path: Path) -> Dict[str, int]:
        try:
            lines = read_text(path).splitlines()
        except OSError:
            return {}
        counters: Dict[str, int] = {}
        index = 0
        while index + 1 < len(lines):
            header = lines[index].split()
            values = lines[index + 1].split()
            index += 2
            if not header or not values or header[0] != values[0]:
                continue
            protocol = header[0].rstrip(":")
            for key, raw in zip(header[1:], values[1:]):
                try:
                    counters[f"{protocol}.{key}"] = int(raw)
                except ValueError:
                    continue
        return counters

    def _protocol_counters(self) -> Dict[str, int]:
        counters = self._paired_counters(self.proc_root / "net" / "snmp")
        counters.update(
            self._paired_counters(self.proc_root / "net" / "netstat")
        )
        softnet_dropped = softnet_squeezed = 0
        try:
            softnet_lines = read_text(
                self.proc_root / "net" / "softnet_stat"
            ).splitlines()
        except OSError:
            softnet_lines = []
        for line in softnet_lines:
            fields = line.split()
            try:
                softnet_dropped += int(fields[1], 16)
                softnet_squeezed += int(fields[2], 16)
            except (IndexError, ValueError):
                continue
        counters["Softnet.Dropped"] = softnet_dropped
        counters["Softnet.Squeezed"] = softnet_squeezed
        return counters

    def _protocols(self, elapsed: float) -> ProtocolStats:
        current = self._protocol_counters()

        def rate(key: str) -> float:
            previous = self._last_protocols.get(key)
            if previous is None or elapsed <= 0:
                return 0.0
            return max(current.get(key, previous) - previous, 0) / elapsed

        protocols = ProtocolStats(
            tcp_in_rate=rate("Tcp.InSegs"),
            tcp_out_rate=rate("Tcp.OutSegs"),
            tcp_retrans_rate=rate("Tcp.RetransSegs"),
            udp_in_rate=rate("Udp.InDatagrams"),
            udp_out_rate=rate("Udp.OutDatagrams"),
            tcp_attempt_fail_rate=rate("Tcp.AttemptFails"),
            tcp_reset_rate=rate("Tcp.EstabResets"),
            tcp_timeout_rate=rate("TcpExt.TCPTimeouts"),
            listen_drop_rate=rate("TcpExt.ListenDrops"),
            softnet_drop_rate=rate("Softnet.Dropped"),
            softnet_squeeze_rate=rate("Softnet.Squeezed"),
        )
        self._last_protocols = current
        return protocols

    def _sockets(self) -> SocketStats:
        path = self.proc_root / "net" / "sockstat"
        try:
            lines = read_text(path).splitlines()
        except OSError:
            return SocketStats()
        values: Dict[str, Dict[str, int]] = {}
        for line in lines:
            fields = line.replace(":", "").split()
            if not fields:
                continue
            section: Dict[str, int] = {}
            for index in range(1, len(fields) - 1, 2):
                try:
                    section[fields[index]] = int(fields[index + 1])
                except ValueError:
                    continue
            values[fields[0]] = section
        return SocketStats(
            used=values.get("sockets", {}).get("used", 0),
            tcp_in_use=values.get("TCP", {}).get("inuse", 0),
            tcp_orphan=values.get("TCP", {}).get("orphan", 0),
            tcp_time_wait=values.get("TCP", {}).get("tw", 0),
            udp_in_use=values.get("UDP", {}).get("inuse", 0),
        )

    def _filesystem(self) -> FilesystemStats:
        stats = os.statvfs(self.home_path)
        total = stats.f_blocks * stats.f_frsize
        available = stats.f_bavail * stats.f_frsize
        used = max(total - stats.f_bfree * stats.f_frsize, 0)
        return FilesystemStats(
            path=str(self.home_path),
            total=total,
            used=used,
            available=available,
            inodes_total=stats.f_files,
            inodes_used=max(stats.f_files - stats.f_ffree, 0),
            inodes_available=stats.f_favail,
        )

    def _runtime(self, visible_processes: int) -> RuntimeStats:
        try:
            self_stat = read_text(self.proc_root / "self" / "stat")
            current_pid = int(self_stat.split(" ", 1)[0])
        except (OSError, ValueError, IndexError):
            current_pid = os.getpid()
        try:
            open_files = sum(1 for _ in (self.proc_root / "self" / "fd").iterdir())
        except OSError:
            open_files = 0
        soft_limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        open_limit = None if soft_limit == resource.RLIM_INFINITY else int(soft_limit)
        return RuntimeStats(
            pid_namespace_isolated=current_pid == 1,
            visible_processes=visible_processes,
            open_files=open_files,
            open_files_limit=open_limit,
        )

    def sample(self) -> Snapshot:
        now = time.monotonic()
        elapsed = now - self._last_sample_time if self._last_sample_time else 0.0
        warnings: List[str] = []
        memory = self._memory()
        try:
            processes, _ = self._processes(elapsed, memory.total)
        except OSError as error:
            processes = []
            warnings.append(f"Procesos ocultos por el sandbox: {error}")
        try:
            connections = self._connections(processes)
        except OSError as error:
            connections = ()
            warnings.append(f"Conexiones parcialmente ocultas por el sandbox: {error}")
        connection_counts = Counter(
            connection.pid for connection in connections if connection.pid is not None
        )
        processes = [
            dataclasses.replace(process, connections=connection_counts[process.pid])
            for process in processes
        ]
        try:
            interfaces = self._network(elapsed)
        except OSError as error:
            interfaces = ()
            warnings.append(f"Red no disponible en /proc: {error}")
        pressure = self._pressure()
        protocols = self._protocols(elapsed)
        sockets = self._sockets()
        filesystem = self._filesystem()
        runtime = self._runtime(len(processes))
        cpu_usage, cpu_iowait, cpu_steal = self._cpu()
        if runtime.pid_namespace_isolated:
            warnings.append(
                "PID namespace aislado: otras sesiones y transferencias pueden no ser visibles"
            )
        self._last_sample_time = now
        return Snapshot(
            timestamp=time.time(),
            hostname=socket.gethostname(),
            username=getpass.getuser(),
            uptime=self._uptime(),
            load=self._load(),
            cpu_percent=cpu_usage,
            cpu_iowait_percent=cpu_iowait,
            cpu_steal_percent=cpu_steal,
            cpu_count=self.cpu_count,
            memory=memory,
            interfaces=interfaces,
            processes=tuple(processes),
            connections=connections,
            ssh_session=self._ssh_session(),
            pressure=pressure,
            protocols=protocols,
            sockets=sockets,
            filesystem=filesystem,
            runtime=runtime,
            warnings=tuple(warnings),
        )


def snapshot_dict(snapshot: Snapshot) -> Mapping[str, object]:
    return dataclasses.asdict(snapshot)


def format_endpoint(endpoint: str, width: int) -> str:
    if len(endpoint) <= width:
        return endpoint
    return endpoint[: max(width - 1, 0)] + "…"


def host_port(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def text_snapshot(snapshot: Snapshot) -> str:
    memory = snapshot.memory
    filesystem = snapshot.filesystem
    runtime = snapshot.runtime
    scope = (
        "sesión aislada; otras sesiones pueden estar ocultas"
        if runtime.pid_namespace_isolated
        else "procesos visibles para el UID actual"
    )
    lines = [
        f"sandboxtop {VERSION} — {snapshot.username}@{snapshot.hostname}",
        f"ALCANCE: {scope}; CPU/RAM/red pertenecen al namespace visible",
        (
            f"Uptime {human_duration(snapshot.uptime)} | "
            f"Load {snapshot.load[0]:.2f} {snapshot.load[1]:.2f} {snapshot.load[2]:.2f} | "
            f"CPU {snapshot.cpu_percent:.1f}% "
            f"(iowait {snapshot.cpu_iowait_percent:.1f}%, "
            f"steal {snapshot.cpu_steal_percent:.1f}%, {snapshot.cpu_count} cores)"
        ),
        (
            f"RAM {human_bytes(memory.used)} / {human_bytes(memory.total)} "
            f"({percent(memory.used, memory.total):.1f}%) | "
            f"Swap {human_bytes(memory.swap_used)} / {human_bytes(memory.swap_total)}"
        ),
        (
            f"FS {filesystem.path}: {human_bytes(filesystem.used)} / "
            f"{human_bytes(filesystem.total)} "
            f"({percent(filesystem.used, filesystem.total):.1f}%; cuota no garantizada) | "
            f"inodos {filesystem.inodes_used}/{filesystem.inodes_total} "
            f"({percent(filesystem.inodes_used, filesystem.inodes_total):.1f}%)"
        ),
        (
            f"PSI avg10: CPU {snapshot.pressure.cpu_some:.2f}% | "
            f"RAM {snapshot.pressure.memory_some:.2f}%/"
            f"{snapshot.pressure.memory_full:.2f}% full | "
            f"I/O {snapshot.pressure.io_some:.2f}%/"
            f"{snapshot.pressure.io_full:.2f}% full"
        ),
        (
            f"SESIÓN: {runtime.visible_processes} procesos visibles | "
            f"FD {runtime.open_files}/"
            f"{runtime.open_files_limit if runtime.open_files_limit is not None else '∞'}"
        ),
    ]
    if snapshot.ssh_session is not None:
        session = snapshot.ssh_session
        lines.append(
            "SSH ACTUAL "
            f"{host_port(session.client_address, session.client_port)} -> "
            f"{host_port(session.server_address, session.server_port)}"
        )
    lines.extend(
        ("", "NETWORK (namespace visible; no necesariamente exclusivo de la cuenta)")
    )
    if snapshot.interfaces:
        for interface in snapshot.interfaces:
            lines.append(
                f"  {interface.name:<12} "
                f"RX {human_bytes(interface.rx_rate)}/s "
                f"TX {human_bytes(interface.tx_rate)}/s "
                f"total {human_bytes(interface.rx_bytes)} / {human_bytes(interface.tx_bytes)} | "
                f"pkt/s {interface.rx_packets_rate:.0f}/{interface.tx_packets_rate:.0f} "
                f"drop/s {interface.rx_drop_rate:.1f}/{interface.tx_drop_rate:.1f} "
                f"err {interface.rx_errors}/{interface.tx_errors}"
            )
    else:
        lines.append("  Sin interfaces visibles")
    states = Counter(connection.state for connection in snapshot.connections)
    protocols = snapshot.protocols
    sockets = snapshot.sockets
    lines.extend(
        [
            (
                f"  TCP segmentos/s in {protocols.tcp_in_rate:.1f} "
                f"out {protocols.tcp_out_rate:.1f} "
                f"retrans {protocols.tcp_retrans_rate:.1f} | "
                f"UDP datagramas/s in {protocols.udp_in_rate:.1f} "
                f"out {protocols.udp_out_rate:.1f}"
            ),
            (
                f"  TCP salud/s fallos {protocols.tcp_attempt_fail_rate:.1f} "
                f"resets {protocols.tcp_reset_rate:.1f} "
                f"timeouts {protocols.tcp_timeout_rate:.1f} "
                f"listen-drops {protocols.listen_drop_rate:.1f} | "
                f"softnet drops {protocols.softnet_drop_rate:.1f} "
                f"squeeze {protocols.softnet_squeeze_rate:.1f}"
            ),
            (
                f"  SOCKETS visibles usados {sockets.used} | "
                f"TCP in-use {sockets.tcp_in_use} orphan {sockets.tcp_orphan} "
                f"time-wait {sockets.tcp_time_wait} | UDP {sockets.udp_in_use}"
            ),
            "",
            (
                f"CONNECTIONS {len(snapshot.connections)} | "
                f"established {states['ESTABLISHED']} | listen {states['LISTEN']} | "
                f"time_wait {states['TIME_WAIT']}"
            ),
            "",
            "TOP PROCESSES",
            "  PID     CPU%   MEM%      RSS  CONN  COMMAND",
        ]
    )
    for process in sorted(
        snapshot.processes,
        key=lambda item: (item.cpu_percent, item.memory_percent),
        reverse=True,
    )[:15]:
        lines.append(
            f"  {process.pid:<7} {process.cpu_percent:5.1f} "
            f"{process.memory_percent:5.1f} {human_bytes(process.rss_bytes):>9} "
            f"{process.connections:5d}  {process.command}"
        )
    lines.extend(f"WARNING: {warning}" for warning in snapshot.warnings)
    return "\n".join(lines)


class Dashboard:
    PROCESS_SORTS = ("cpu", "memory", "connections", "pid")

    def __init__(self, collector: ProcCollector, interval: float, no_color: bool) -> None:
        self.collector = collector
        self.interval = interval
        self.no_color = no_color
        self.view = "processes"
        self.sort_index = 0
        self.scroll = 0
        self.paused = False
        self.snapshot: Optional[Snapshot] = None

    @staticmethod
    def _bar(value: float, width: int) -> str:
        width = max(width, 3)
        filled = min(max(int(percent(value, 100.0) * width / 100.0), 0), width)
        return "[" + "#" * filled + "." * (width - filled) + "]"

    @staticmethod
    def _add(window: object, y: int, x: int, text: str, attr: int = 0) -> None:
        try:
            height, width = window.getmaxyx()
            if y < 0 or y >= height or x >= width:
                return
            window.addnstr(y, x, text, max(width - x - 1, 0), attr)
        except Exception:
            return

    def _colors(self, curses: object) -> Mapping[str, int]:
        if self.no_color or not curses.has_colors():
            return {"title": curses.A_BOLD, "good": 0, "warn": 0, "dim": curses.A_DIM}
        try:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
        except curses.error:
            return {"title": curses.A_BOLD, "good": 0, "warn": 0, "dim": curses.A_DIM}
        return {
            "title": curses.color_pair(1) | curses.A_BOLD,
            "good": curses.color_pair(2),
            "warn": curses.color_pair(3),
            "dim": curses.A_DIM,
        }

    def _draw_header(self, window: object, colors: Mapping[str, int]) -> int:
        assert self.snapshot is not None
        snapshot = self.snapshot
        height, width = window.getmaxyx()
        self._add(
            window,
            0,
            0,
            f" sandboxtop {VERSION}  {snapshot.username}@{snapshot.hostname} ",
            colors["title"],
        )
        self._add(
            window,
            1,
            0,
            (
                f" Uptime {human_duration(snapshot.uptime)}  "
                f"Load {snapshot.load[0]:.2f} {snapshot.load[1]:.2f} {snapshot.load[2]:.2f}"
            ),
        )
        scope = (
            "SESION AISLADA"
            if snapshot.runtime.pid_namespace_isolated
            else "UID VISIBLE"
        )
        self._add(
            window,
            2,
            0,
            f" Alcance {scope}; CPU/RAM/red = namespace visible",
            colors["warn"] if snapshot.runtime.pid_namespace_isolated else colors["dim"],
        )
        bar_width = max(min(width - 35, 36), 8)
        self._add(
            window,
            3,
            0,
            (
                f" CPU {self._bar(snapshot.cpu_percent, bar_width)} "
                f"{snapshot.cpu_percent:5.1f}% "
                f"wait {snapshot.cpu_iowait_percent:.1f}% "
                f"steal {snapshot.cpu_steal_percent:.1f}%"
            ),
            colors["good"] if snapshot.cpu_percent < 80 else colors["warn"],
        )
        memory = snapshot.memory
        memory_pct = percent(memory.used, memory.total)
        self._add(
            window,
            4,
            0,
            (
                f" RAM {self._bar(memory_pct, bar_width)} {memory_pct:5.1f}% "
                f"{human_bytes(memory.used)}/{human_bytes(memory.total)}"
            ),
            colors["good"] if memory_pct < 85 else colors["warn"],
        )
        y = 5
        if memory.swap_total:
            swap_pct = percent(memory.swap_used, memory.swap_total)
            self._add(
                window,
                y,
                0,
                (
                    f" SWP {self._bar(swap_pct, bar_width)} {swap_pct:5.1f}% "
                    f"{human_bytes(memory.swap_used)}/{human_bytes(memory.swap_total)}"
                ),
            )
            y += 1
        filesystem = snapshot.filesystem
        filesystem_pct = percent(filesystem.used, filesystem.total)
        self._add(
            window,
            y,
            0,
            (
                f" FS  {self._bar(filesystem_pct, bar_width)} {filesystem_pct:5.1f}% "
                f"{human_bytes(filesystem.used)}/{human_bytes(filesystem.total)} "
                f"inodos {percent(filesystem.inodes_used, filesystem.inodes_total):.1f}% "
                "(visible; no garantiza cuota)"
            ),
        )
        y += 1
        pressure = snapshot.pressure
        self._add(
            window,
            y,
            0,
            (
                f" PSI avg10 CPU {pressure.cpu_some:.2f}%  "
                f"RAM {pressure.memory_some:.2f}/{pressure.memory_full:.2f}%  "
                f"I/O {pressure.io_some:.2f}/{pressure.io_full:.2f}%"
            ),
            colors["warn"]
            if max(pressure.cpu_some, pressure.memory_full, pressure.io_full) >= 10
            else colors["dim"],
        )
        y += 1
        if snapshot.ssh_session is not None:
            session = snapshot.ssh_session
            self._add(
                window,
                y,
                0,
                (
                    " SSH actual "
                    f"{host_port(session.client_address, session.client_port)} -> "
                    f"{host_port(session.server_address, session.server_port)}"
                ),
                colors["good"],
            )
            y += 1
        return min(y, height - 1)

    def _draw_network(self, window: object, y: int, colors: Mapping[str, int]) -> int:
        assert self.snapshot is not None
        self._add(window, y, 0, " NETWORK (namespace visible)", colors["title"])
        y += 1
        interfaces = self.snapshot.interfaces[:3]
        if not interfaces:
            self._add(window, y, 2, "No hay interfaces visibles", colors["dim"])
            y += 1
        else:
            for interface in interfaces:
                self._add(
                    window,
                    y,
                    2,
                    (
                        f"{interface.name:<10} "
                        f"RX {human_bytes(interface.rx_rate):>10}/s  "
                        f"TX {human_bytes(interface.tx_rate):>10}/s  "
                        f"total {human_bytes(interface.rx_bytes)} / {human_bytes(interface.tx_bytes)}"
                    ),
                )
                y += 1
        states = Counter(connection.state for connection in self.snapshot.connections)
        interface_packets = sum(
            interface.rx_packets_rate + interface.tx_packets_rate
            for interface in self.snapshot.interfaces
        )
        interface_drops = sum(
            interface.rx_drop_rate + interface.tx_drop_rate
            for interface in self.snapshot.interfaces
        )
        interface_errors = sum(
            interface.rx_errors + interface.tx_errors
            for interface in self.snapshot.interfaces
        )
        self._add(
            window,
            y,
            2,
            (
                f"Interfaces pkt/s {interface_packets:.0f}  "
                f"drops/s {interface_drops:.1f}  errors total {interface_errors}"
            ),
            colors["warn"] if interface_drops > 0 else colors["dim"],
        )
        y += 1
        self._add(
            window,
            y,
            2,
            (
                f"Conexiones {len(self.snapshot.connections)}  "
                f"EST {states['ESTABLISHED']}  LISTEN {states['LISTEN']}  "
                f"TIME_WAIT {states['TIME_WAIT']}"
            ),
        )
        y += 1
        protocols = self.snapshot.protocols
        self._add(
            window,
            y,
            2,
            (
                f"TCP/s in {protocols.tcp_in_rate:.0f} out {protocols.tcp_out_rate:.0f} "
                f"retrans {protocols.tcp_retrans_rate:.1f}  "
                f"UDP/s in {protocols.udp_in_rate:.0f} out {protocols.udp_out_rate:.0f}"
            ),
        )
        y += 1
        sockets = self.snapshot.sockets
        self._add(
            window,
            y,
            2,
            (
                f"TCP health/s fail {protocols.tcp_attempt_fail_rate:.1f} "
                f"reset {protocols.tcp_reset_rate:.1f} timeout {protocols.tcp_timeout_rate:.1f} "
                f"listen-drop {protocols.listen_drop_rate:.1f} | "
                f"sockets {sockets.used} tw {sockets.tcp_time_wait}"
            ),
            colors["warn"]
            if protocols.listen_drop_rate > 0 or protocols.tcp_timeout_rate > 0
            else colors["dim"],
        )
        return y + 1

    def _sorted_processes(self) -> List[ProcessStats]:
        assert self.snapshot is not None
        sort_name = self.PROCESS_SORTS[self.sort_index]
        key = {
            "cpu": lambda item: (item.cpu_percent, item.memory_percent),
            "memory": lambda item: (item.memory_percent, item.cpu_percent),
            "connections": lambda item: (item.connections, item.cpu_percent),
            "pid": lambda item: (-item.pid, 0),
        }[sort_name]
        return sorted(self.snapshot.processes, key=key, reverse=True)

    def _draw_processes(
        self, window: object, y: int, colors: Mapping[str, int]
    ) -> None:
        height, _ = window.getmaxyx()
        sort_name = self.PROCESS_SORTS[self.sort_index]
        self._add(
            window,
            y,
            0,
            f" PROCESSES  sort={sort_name}  p:sort  c:connections",
            colors["title"],
        )
        y += 1
        self._add(
            window,
            y,
            0,
            " PID      USER       S   CPU%   MEM%       RSS  CONN  COMMAND",
            colors["dim"],
        )
        y += 1
        rows = max(height - y - 1, 0)
        processes = self._sorted_processes()
        self.scroll = min(self.scroll, max(len(processes) - rows, 0))
        for process in processes[self.scroll : self.scroll + rows]:
            self._add(
                window,
                y,
                0,
                (
                    f" {process.pid:<8} {process.user[:10]:<10} {process.state:<1} "
                    f"{process.cpu_percent:6.1f} {process.memory_percent:6.1f} "
                    f"{human_bytes(process.rss_bytes):>9} {process.connections:5d}  "
                    f"{process.command}"
                ),
            )
            y += 1

    def _draw_connections(
        self, window: object, y: int, colors: Mapping[str, int]
    ) -> None:
        assert self.snapshot is not None
        height, width = window.getmaxyx()
        self._add(
            window,
            y,
            0,
            " CONNECTIONS  c:processes  (solo sockets visibles para este usuario)",
            colors["title"],
        )
        y += 1
        endpoint_width = max(min((width - 41) // 2, 28), 10)
        self._add(
            window,
            y,
            0,
            (
                f" PROTO {'LOCAL':<{endpoint_width}} {'REMOTE':<{endpoint_width}} "
                f"{'STATE':<12} {'PID':>7}  PROCESS"
            ),
            colors["dim"],
        )
        y += 1
        rows = max(height - y - 1, 0)
        connections = sorted(
            self.snapshot.connections,
            key=lambda item: (item.state != "ESTABLISHED", item.protocol, item.local),
        )
        self.scroll = min(self.scroll, max(len(connections) - rows, 0))
        for connection in connections[self.scroll : self.scroll + rows]:
            self._add(
                window,
                y,
                0,
                (
                    f" {connection.protocol:<5} "
                    f"{format_endpoint(connection.local, endpoint_width):<{endpoint_width}} "
                    f"{format_endpoint(connection.remote, endpoint_width):<{endpoint_width}} "
                    f"{connection.state:<12} "
                    f"{str(connection.pid or '-'):>7}  {connection.process}"
                ),
            )
            y += 1

    def _draw(self, window: object, curses: object, colors: Mapping[str, int]) -> None:
        window.erase()
        height, width = window.getmaxyx()
        if height < 20 or width < 60:
            self._add(window, 0, 0, "Terminal demasiado pequeña; mínimo recomendado 60x20.")
            window.refresh()
            return
        y = self._draw_header(window, colors)
        y = self._draw_network(window, y, colors)
        if self.view == "processes":
            self._draw_processes(window, y, colors)
        else:
            self._draw_connections(window, y, colors)
        footer = " q salir | espacio pausa | r actualizar | ↑/↓ desplazar | h ayuda "
        if self.paused:
            footer += "| PAUSADO "
        self._add(window, height - 1, 0, footer, colors["warn"] if self.paused else colors["dim"])
        window.refresh()

    def _help(self, window: object, curses: object, colors: Mapping[str, int]) -> None:
        lines = (
            "sandboxtop — teclas",
            "",
            "q             salir",
            "espacio       pausar/reanudar muestreo",
            "r             actualizar inmediatamente",
            "p             cambiar orden de procesos",
            "c             alternar procesos/conexiones",
            "flechas/PgUp  desplazar tabla",
            "h o ?         esta ayuda",
            "",
            "La red por interfaz es exacta según /proc/net/dev.",
            "CONN cuenta sockets atribuibles; no representa bytes por proceso.",
            "",
            "Presiona cualquier tecla para volver.",
        )
        window.erase()
        for index, line in enumerate(lines):
            self._add(window, index, 1, line, colors["title"] if index == 0 else 0)
        window.refresh()
        window.getch()

    def run(self) -> int:
        import curses

        def wrapped(window: object) -> None:
            try:
                curses.curs_set(0)
            except curses.error:
                pass
            window.keypad(True)
            window.timeout(max(int(self.interval * 1000), 100))
            colors = self._colors(curses)
            force_refresh = True
            while True:
                if force_refresh or (not self.paused):
                    self.snapshot = self.collector.sample()
                    force_refresh = False
                self._draw(window, curses, colors)
                key = window.getch()
                if key in (ord("q"), ord("Q")):
                    return
                if key == ord(" "):
                    self.paused = not self.paused
                elif key in (ord("r"), ord("R")):
                    force_refresh = True
                elif key in (ord("p"), ord("P")):
                    self.sort_index = (self.sort_index + 1) % len(self.PROCESS_SORTS)
                    self.scroll = 0
                elif key in (ord("c"), ord("C")):
                    self.view = "connections" if self.view == "processes" else "processes"
                    self.scroll = 0
                elif key in (ord("h"), ord("?")):
                    self._help(window, curses, colors)
                elif key == curses.KEY_UP:
                    self.scroll = max(self.scroll - 1, 0)
                elif key == curses.KEY_DOWN:
                    self.scroll += 1
                elif key == curses.KEY_PPAGE:
                    self.scroll = max(self.scroll - 10, 0)
                elif key == curses.KEY_NPAGE:
                    self.scroll += 10

        try:
            curses.wrapper(wrapped)
        except KeyboardInterrupt:
            return 130
        return 0


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Monitor TUI de CPU, memoria, procesos, tráfico y conexiones para "
            "sandboxes Linux sin privilegios."
        ),
        epilog=(
            "Teclas: q salir, espacio pausar, p ordenar, c conexiones, "
            "flechas desplazar, h ayuda."
        ),
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="intervalo de actualización (0.25–60; predeterminado: 2)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="imprimir una fotografía y salir; útil sin terminal interactiva",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="con --once, producir JSON en vez de texto",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="desactivar colores de la interfaz",
    )
    parser.add_argument(
        "--proc-root",
        type=Path,
        default=Path("/proc"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--version", action="version", version=f"sandboxtop {VERSION}")
    args = parser.parse_args(argv)
    if not 0.25 <= args.interval <= 60:
        parser.error("--interval debe estar entre 0.25 y 60 segundos")
    if args.json and not args.once:
        parser.error("--json requiere --once")
    return args


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    collector = ProcCollector(args.proc_root)
    if not collector.available():
        print(
            f"ERROR: procfs no está disponible en {args.proc_root}. "
            "Esta herramienta debe ejecutarse en Linux con /proc montado.",
            file=sys.stderr,
        )
        return 3
    try:
        if args.once or not (sys.stdin.isatty() and sys.stdout.isatty()):
            collector.sample()
            if args.interval > 0:
                time.sleep(min(args.interval, 1.0))
            snapshot = collector.sample()
            if args.json:
                print(json.dumps(snapshot_dict(snapshot), ensure_ascii=False, indent=2))
            else:
                print(text_snapshot(snapshot))
            return 0
        return Dashboard(collector, args.interval, args.no_color).run()
    except (OSError, ValueError, IndexError) as error:
        print(f"ERROR: no se pudieron leer las métricas: {error}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
