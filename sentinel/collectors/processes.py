"""Nonblocking CPU samples; process identity includes creation time to avoid PID reuse."""
import ntpath
import os
import re
from ..models import Observation

SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "wininit.exe", "winlogon.exe", "smss.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}


def path_flags(name: str, path: str) -> dict:
    normalized = ntpath.normcase(ntpath.normpath(path)) if path else ""
    windows = ntpath.normcase(ntpath.normpath(os.environ.get("WINDIR", r"C:\Windows")))
    system_dirs = {ntpath.join(windows, part) for part in ("system32", "syswow64", "system32\\wbem")}
    # smss normally lives in System32 too. Unknown paths remain unknown.
    return {
        "system_name_wrong_path": bool(path and name.lower() in SYSTEM_NAMES and ntpath.dirname(normalized) not in system_dirs),
        "user_writable_location": any(part in normalized for part in ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\public\\")),
    }


class ProcessCollector:
    def __init__(self):
        import psutil
        self.psutil = psutil
        self.samples = {}
        self.warnings = []

    def collect(self) -> list[Observation]:
        psutil = self.psutil
        rows, live = [], set()
        denied = 0
        count = max(1, psutil.cpu_count() or 1)
        for process in psutil.process_iter():
            try:
                access_limited = False
                def read(method, default):
                    nonlocal access_limited
                    try:
                        return method()
                    except psutil.AccessDenied:
                        access_limited = True
                        return default
                with process.oneshot():
                    pid, created = process.pid, process.create_time()
                    identity = (pid, created)
                    live.add(identity)
                    previous = self.samples.get(identity)
                    # Keep the same psutil object so cpu_percent has a previous sample.
                    sampled = previous[0] if previous else process
                    raw_cpu = sampled.cpu_percent(None)
                    cpu = raw_cpu / count if previous else 0.0
                    streak = (previous[1] + 1) if previous and cpu >= 25 else (1 if cpu >= 25 else 0)
                    self.samples[identity] = (sampled, streak)
                    name = read(process.name, f"PID {pid}")
                    exe = read(process.exe, "")
                    command = " ".join(read(process.cmdline, []))[:8192]
                    parent = read(process.parent, None)
                    try:
                        parent_name = parent.name().lower() if parent else ""
                    except (psutil.Error, OSError):
                        parent_name = ""
                    memory_info = read(process.memory_info, None)
                    memory = memory_info.rss if memory_info else 0
                if access_limited:
                    denied += 1
                data = dict(pid=pid, created=created, name=name, path=exe,
                            cpu_percent=round(cpu, 1), cpu_ready=previous is not None,
                            high_cpu_samples=streak, rss_mb=round(memory / 1048576, 1),
                            access_limited=access_limited, memory_known=memory_info is not None,
                            parent_name=parent_name,
                            encoded_shell=bool(name.lower() in {"powershell.exe", "pwsh.exe"} and re.search(r"(?:^|\s)-(?:e|en|enc|enco|encodedcommand)(?:\s|:)", command, re.I)),
                            office_child_shell=parent_name in OFFICE and name.lower() in SHELLS,
                            **path_flags(name, exe))
                # Command lines can contain passwords. Store only derived flags.
                rows.append(Observation("process", f"{pid}:{created}", data))
            except psutil.AccessDenied:
                denied += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
        self.samples = {key: value for key, value in self.samples.items() if key in live}
        self.warnings = [f"{denied} protected processes could not be fully inspected."] if denied else []
        return rows

    def connections(self) -> list[dict]:
        try:
            return [dict(pid=c.pid, protocol="TCP" if c.type == 1 else "UDP", status=c.status,
                         local_ip=c.laddr.ip, local_port=c.laddr.port,
                         remote_ip=c.raddr.ip if c.raddr else "", remote_port=c.raddr.port if c.raddr else 0)
                    for c in self.psutil.net_connections(kind="inet") if c.laddr]
        except self.psutil.AccessDenied:
            self.warnings.append("Connection ownership unavailable: access denied.")
            return []
