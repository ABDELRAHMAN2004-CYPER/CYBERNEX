"""Nmap scanner wrapper.
Runs Nmap via subprocess (no shell) and parses XML output.
Only scans targets that look like localhost or private/lab addresses unless explicitly allowed.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Callable, List, Optional


@dataclass
class PortInfo:
    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    ostype: str = ""

    @property
    def version_display(self) -> str:
        parts = [p for p in (self.product, self.version, self.extrainfo) if p]
        return " ".join(parts).strip()


@dataclass
class HostInfo:
    ip: str
    hostname: str = ""
    state: str = ""
    os_name: str = ""
    os_accuracy: str = ""
    ports: List[PortInfo] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    scan_type: str
    started_at: str
    finished_at: str = ""
    hosts: List[HostInfo] = field(default_factory=list)
    command: str = ""
    error: str = ""
    raw_xml: str = ""

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "scan_type": self.scan_type,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "command": self.command,
            "error": self.error,
            "hosts": [
                {
                    "ip": h.ip,
                    "hostname": h.hostname,
                    "state": h.state,
                    "os_name": h.os_name,
                    "os_accuracy": h.os_accuracy,
                    "ports": [asdict(p) | {"version_display": p.version_display} for p in h.ports],
                }
                for h in self.hosts
            ],
        }


class ScanError(Exception):
    pass


def _find_nmap() -> str:
    exe = shutil.which("nmap")
    if exe:
        return exe
    # Common Windows install location
    if platform.system() == "Windows":
        for candidate in [
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
        ]:
            try:
                with open(candidate, "rb"):
                    return candidate
            except OSError:
                continue
    raise ScanError("Nmap not found. Install Nmap and ensure it is on PATH.")


_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:/]{1,253}$")
_PORTS_RE = re.compile(r"^(top-\d{1,4}|\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*)$")


def is_authorized_target(target: str) -> bool:
    """Allow localhost and private/reserved lab ranges only (safe default)."""
    t = target.strip().lower()
    if t in {"localhost", "127.0.0.1", "::1"}:
        return True
    # Strip CIDR for basic check
    host_part = t.split("/")[0]
    try:
        ip = ipaddress.ip_address(host_part)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        pass
    # Allow simple local hostnames (no dots or .local)
    if t.endswith(".local") or ( "." not in t and _HOST_RE.match(t)):
        return True
    return False


def validate_target(target: str, allow_public: bool = False) -> str:
    target = target.strip()
    if not target:
        raise ScanError("Target is required.")
    if not _HOST_RE.match(target):
        raise ScanError("Invalid target format. Use an IP address or hostname.")
    # Reject anything that looks like an argument injection
    if target.startswith("-"):
        raise ScanError("Invalid target.")
    if not allow_public and not is_authorized_target(target):
        raise ScanError(
            "Target is not in an authorized lab/local range. "
            "Only localhost and private network targets are allowed by default."
        )
    # Extra validation for IPs
    host_part = target.split("/")[0]
    try:
        ip = ipaddress.ip_address(host_part)
        # block multicast/unspecified
        if ip.is_multicast or ip.is_unspecified:
            raise ScanError("Target IP is not allowed.")
        # limit CIDR size
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            if net.num_addresses > 256:
                raise ScanError("Network range too large (max /24).")
    except ValueError:
        # hostname: ok if matches pattern
        pass
    return target


def validate_ports(ports: str) -> str:
    p = (ports or "top-100").strip().lower()
    if not _PORTS_RE.match(p):
        raise ScanError("Invalid ports. Use top-100/top-1000 or a range like 1-1024 or 80,443.")
    if p.startswith("top-"):
        n = int(p.split("-", 1)[1])
        if n < 1 or n > 1000:
            raise ScanError("top-N must be between 1 and 1000.")
        return p
    # validate numeric ranges
    for part in p.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            ai, bi = int(a), int(b)
            if ai < 1 or bi > 65535 or ai > bi:
                raise ScanError("Port range must be between 1 and 65535.")
        else:
            v = int(part)
            if v < 1 or v > 65535:
                raise ScanError("Port must be between 1 and 65535.")
    return p


def _ports_args(ports: str) -> List[str]:
    p = validate_ports(ports)
    if p.startswith("top-"):
        return ["--top-ports", p.split("-", 1)[1]]
    return ["-p", p]


def _build_args(nmap: str, target: str, scan_type: str, ports: str = "top-100", timing: str = "T4", no_ping: bool = True) -> List[str]:
    # Safe, controlled scan configurations (no exploit/vuln scripts).
    timing = (timing or "T4").upper()
    if timing not in {"T2", "T3", "T4", "T5"}:
        raise ScanError("Timing must be T2, T3, T4, or T5.")
    common = [nmap, "--max-retries", "1", "--host-timeout", "180s", "-oX", "-", f"-{timing}"]
    if no_ping:
        common.append("-Pn")

    if scan_type == "discovery":
        return [nmap, "-sn", f"-{timing}", "-oX", "-", target]
    if scan_type == "basic":
        args = common + _ports_args(ports) + [target]
    elif scan_type == "service":
        args = common + ["-sV"] + _ports_args(ports) + [target]
    elif scan_type == "os":
        args = common + ["-sV", "-O"] + _ports_args(ports) + [target]
    elif scan_type == "udp":
        # limited UDP scan (top ports) to keep it practical.
        p = validate_ports(ports)
        udp_ports = ["--top-ports", p.split("-", 1)[1]] if p.startswith("top-") else ["-p", p]
        args = common + ["-sU"] + udp_ports + [target]
    else:
        raise ScanError(f"Unknown scan type: {scan_type}")
    return args


def _parse_xml(xml_text: str, result: ScanResult) -> None:
    if not xml_text.strip():
        result.error = result.error or "Nmap returned no XML output."
        return
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        result.error = f"Failed to parse Nmap XML: {e}"
        return

    for host_el in root.findall("host"):
        status = host_el.find("status")
        state = status.get("state", "") if status is not None else ""
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        ip = addr_el.get("addr", "") if addr_el is not None else ""
        hostname = ""
        hn = host_el.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")

        os_name = ""
        os_accuracy = ""
        osmatch = host_el.find("os/osmatch")
        if osmatch is not None:
            os_name = osmatch.get("name", "")
            os_accuracy = osmatch.get("accuracy", "")

        host = HostInfo(ip=ip, hostname=hostname, state=state, os_name=os_name, os_accuracy=os_accuracy)
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                pstate = state_el.get("state", "") if state_el is not None else ""
                if pstate != "open":
                    continue  # show open ports (observed). Closed/filtered not listed.
                svc = port_el.find("service")
                host.ports.append(PortInfo(
                    port=int(port_el.get("portid", "0")),
                    protocol=port_el.get("protocol", ""),
                    state=pstate,
                    service=(svc.get("name", "") if svc is not None else ""),
                    product=(svc.get("product", "") if svc is not None else ""),
                    version=(svc.get("version", "") if svc is not None else ""),
                    extrainfo=(svc.get("extrainfo", "") if svc is not None else ""),
                    ostype=(svc.get("ostype", "") if svc is not None else ""),
                ))
        result.hosts.append(host)

    # capture runstats errors/warnings
    runstats = root.find("runstats/finished")
    if runstats is not None:
        summary = runstats.get("summary", "")
        if "0 hosts up" in summary and not result.hosts:
            result.error = result.error or "Host appears down or not responding (0 hosts up)."


def run_scan(
    target: str,
    scan_type: str = "basic",
    allow_public: bool = False,
    timeout: int = 180,
    progress_cb: Optional[Callable[[str], None]] = None,
    ports: str = "top-100",
    timing: str = "T4",
    no_ping: bool = True,
    proc_holder: Optional[dict] = None,
) -> ScanResult:
    """Run an Nmap scan and return parsed results."""
    target = validate_target(target, allow_public=allow_public)
    nmap = _find_nmap()
    args = _build_args(nmap, target, scan_type, ports=ports, timing=timing, no_ping=no_ping)
    # add stats for percent progress (stderr). XML remains on stdout.
    args_stats = args[:-1] + ["--stats-every", "5s"] + [args[-1]]
    result = ScanResult(
        target=target,
        scan_type=scan_type,
        started_at=datetime.now().isoformat(timespec="seconds"),
        command=" ".join(args[:-1] + [target]),
    )
    if progress_cb:
        progress_cb(f"Starting {scan_type} scan against {target}...")

    try:
        proc = subprocess.Popen(args_stats, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, shell=False)
        if proc_holder is not None:
            proc_holder["proc"] = proc
        import time as _time, threading
        start = _time.time()
        out = {"stdout": "", "stderr": ""}
        def _read(pipe, key):
            try: out[key] = pipe.read() or ""
            except Exception: out[key] = ""
        t_out = threading.Thread(target=_read, args=(proc.stdout, "stdout"), daemon=True)
        t_err = threading.Thread(target=_read, args=(proc.stderr, "stderr"), daemon=True)
        t_out.start(); t_err.start()
        last_pct = None
        while proc.poll() is None:
            if proc_holder and proc_holder.get("cancelled"):
                try: proc.kill()
                except Exception: pass
                break
            if _time.time() - start > timeout:
                proc.kill()
                break
            if progress_cb:
                # parse last known % from stderr buffer-safe snapshot
                err = out.get("stderr", "")
                pct = None
                for line in err.splitlines()[::-1]:
                    if "% done" in line.lower():
                        pct = line.strip(); break
                if pct and pct != last_pct:
                    last_pct = pct
                    progress_cb(pct[:200])
                else:
                    elapsed = int(_time.time() - start)
                    if last_pct:
                        progress_cb(f"{last_pct[:120]} | elapsed {elapsed}s")
                    else:
                        progress_cb(f"Scanning... elapsed {elapsed}s (timeout {timeout}s)")
            _time.sleep(2)
        t_out.join(timeout=5); t_err.join(timeout=5)
        stdout, stderr = out["stdout"], out["stderr"]
        if _time.time() - start > timeout and not stdout.strip():
            result.finished_at = datetime.now().isoformat(timespec="seconds")
            result.error = f"Scan timed out after {timeout} seconds."
            if progress_cb: progress_cb(result.error)
            return result
        class _R: pass
        r = _R(); r.returncode = proc.returncode if proc.returncode is not None else -1; r.stdout = stdout; r.stderr = stderr
        proc = r
    except OSError as e:
        result.finished_at = datetime.now().isoformat(timespec="seconds")
        result.error = f"Failed to run Nmap: {e}"
        if progress_cb:
            progress_cb(result.error)
        return result

    result.finished_at = datetime.now().isoformat(timespec="seconds")
    result.raw_xml = proc.stdout or ""
    if proc_holder and proc_holder.get("cancelled"):
        result.error = "Scan cancelled by user."
        if progress_cb:
            progress_cb(result.error)
        return result
    if proc.returncode != 0 and not result.raw_xml.strip():
        err = (proc.stderr or "").strip() or f"Nmap exited with code {proc.returncode}."
        result.error = err
        if progress_cb:
            progress_cb(err)
        return result

    try:
        _parse_xml(result.raw_xml, result)
    except ET.ParseError as e:
        result.error = f"Failed to parse Nmap XML output: {e}"
        if progress_cb:
            progress_cb(result.error)
        return result

    if progress_cb:
        progress_cb(f"Scan finished. Hosts: {len(result.hosts)}")
    return result
