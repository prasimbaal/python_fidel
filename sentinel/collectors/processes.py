"""Nonblocking CPU samples; process identity includes creation time to avoid PID reuse."""
import ntpath
import os
import re
import socket
from ..models import Observation, ProcessIdentity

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
        self.process_ids_by_pid = {}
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
                    parent_pid = read(process.ppid, None)
                    parent = read(process.parent, None)
                    parent_created = None
                    parent_identity = None
                    parent_name = ""
                    try:
                        if parent and parent.pid == parent_pid:
                            observed_parent_created = parent.create_time()
                            if observed_parent_created <= created:
                                parent_created = observed_parent_created
                                parent_identity = ProcessIdentity(
                                    parent.pid, parent_created).key
                                parent_name = parent.name().lower()
                    except (psutil.Error, OSError, ValueError) as error:
                        if parent is not None:
                            access_limited = access_limited or isinstance(error, psutil.AccessDenied)
                    memory_info = read(process.memory_info, None)
                    memory = memory_info.rss if memory_info else 0
                if access_limited:
                    denied += 1
                process_identity = ProcessIdentity(pid, created).key
                data = dict(pid=pid, created=created, process_identity=process_identity,
                            parent_pid=parent_pid, parent_created=parent_created,
                            parent_process_identity=parent_identity, name=name, path=exe,
                            cpu_percent=round(cpu, 1), cpu_ready=previous is not None,
                            high_cpu_samples=streak, rss_mb=round(memory / 1048576, 1),
                            access_limited=access_limited, memory_known=memory_info is not None,
                            parent_name=parent_name,
                            encoded_shell=bool(name.lower() in {"powershell.exe", "pwsh.exe"} and re.search(r"(?:^|\s)-(?:e|en|enc|enco|encodedcommand)(?:\s|:)", command, re.I)),
                            office_child_shell=parent_name in OFFICE and name.lower() in SHELLS,
                            **path_flags(name, exe))
                # Command lines can contain passwords. Store only derived flags.
                rows.append(Observation("process", process_identity, data,
                                        source="psutil.process_iter"))
            except psutil.AccessDenied:
                denied += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
        self.samples = {key: value for key, value in self.samples.items() if key in live}
        candidates = {}
        for observation in rows:
            candidates.setdefault(observation.data["pid"], set()).add(
                observation.data["process_identity"])
        self.process_ids_by_pid = {
            pid: next(iter(identities))
            for pid, identities in candidates.items() if len(identities) == 1
        }
        self.warnings = [f"{denied} protected processes could not be fully inspected."] if denied else []
        return rows

    def connections(self) -> list[dict]:
        try:
            rows = []
            verified_identities = {}
            ownership_denied = False
            for connection in self.psutil.net_connections(kind="inet"):
                if not connection.laddr:
                    continue
                connection_pid = connection.pid
                process_identity = (
                    self.process_ids_by_pid.get(connection_pid)
                    if connection_pid is not None else None
                )
                if process_identity and connection_pid is not None \
                        and connection_pid not in verified_identities:
                    try:
                        current = self.psutil.Process(connection_pid)
                        actual_identity = ProcessIdentity(
                            connection_pid, current.create_time()).key
                        verified_identities[connection_pid] = (
                            process_identity if actual_identity == process_identity else None
                        )
                    except self.psutil.AccessDenied:
                        ownership_denied = True
                        verified_identities[connection_pid] = None
                    except (self.psutil.NoSuchProcess, self.psutil.ZombieProcess,
                            OSError, ValueError):
                        verified_identities[connection_pid] = None
                process_identity = verified_identities.get(connection_pid)
                rows.append(dict(
                    pid=connection_pid,
                    process_identity=process_identity,
                    attribution_source="psutil.net_connections" if process_identity else None,
                    protocol="TCP" if connection.type == socket.SOCK_STREAM else "UDP",
                    status=connection.status,
                    local_ip=connection.laddr.ip, local_port=connection.laddr.port,
                    remote_ip=connection.raddr.ip if connection.raddr else "",
                    remote_port=connection.raddr.port if connection.raddr else 0,
                ))
            if ownership_denied:
                self.warnings.append(
                    "Connection ownership unavailable for protected processes."
                )
            return rows
        except (self.psutil.AccessDenied, OSError):
            self.warnings.append("Connection ownership unavailable: access denied.")
            return []
