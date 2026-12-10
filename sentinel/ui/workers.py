"""Worker boundaries: collectors never touch widgets; queued signals carry results."""
from queue import Empty, Full, Queue
import time
from PyQt6.QtCore import QThread, pyqtSignal
from ..collectors.processes import ProcessCollector
from ..collectors.packets import PacketCapture
from ..collectors.proxy import ProxyCollector
from ..collectors.binaries import BinaryInspector
from ..windows_proxy import WindowsProxyManager
from ..models import Observation


class BinaryWorker(QThread):
    """Inspect suspicious running executables off the sampling thread, once per path/session."""
    observations = pyqtSignal(list)
    status = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.paths = Queue(maxsize=128)
        self.scheduled = set()

    def submit(self, observations):
        for observation in observations:
            data = observation.data
            path = data.get("path")
            suspicious = any(data.get(key) for key in ("system_name_wrong_path", "encoded_shell", "office_child_shell"))
            if not suspicious or not path or path in self.scheduled or len(self.scheduled) >= 512:
                continue
            try:
                self.paths.put_nowait(path)
                self.scheduled.add(path)
            except Full:
                self.status.emit("Automatic binary inspection queue full; inspect additional files manually")
                break

    def run(self):
        inspector = BinaryInspector()
        while not self.isInterruptionRequested():
            try:
                path = self.paths.get(timeout=0.2)
            except Empty:
                continue
            try:
                self.observations.emit([inspector.inspect(path)])
            except (OSError, ValueError) as error:
                self.status.emit(f"Automatic binary inspection skipped: {error}")


class MonitorWorker(QThread):
    observations = pyqtSignal(list)
    processes = pyqtSignal(list)
    connections = pyqtSignal(list)
    status = pyqtSignal(str)
    capture_state = pyqtSignal(bool)
    proxy_state = pyqtSignal(bool)

    def __init__(self, settings):
        super().__init__()
        self.settings = settings
        self.commands = Queue()
        self.events = Queue(maxsize=4096)
        self.dropped = 0
        self.failed = False

    def receive(self, observation):
        try:
            self.events.put_nowait(observation)
        except Full:
            self.dropped += 1

    def run(self):
        capture = PacketCapture(self.receive)
        proxy = ProxyCollector(self.receive)
        windows_proxy = WindowsProxyManager()
        capture_active = False
        try:
            collector = ProcessCollector()
            next_sample = 0
            while not self.isInterruptionRequested():
                try:
                    command = self.commands.get_nowait()
                except Empty:
                    command = None
                if command:
                    try:
                        if isinstance(command, tuple):
                            action, policy = command
                            if action != "proxy_domains":
                                raise ValueError("Unknown collector command")
                            self.settings.trusted_domains = policy["domains"]
                            self.settings.domain_exception_mode = policy["mode"]
                            windows_proxy.update_domains(policy["domains"] if policy["mode"] == "bypass" else [])
                            self.status.emit("Windows proxy domain exceptions updated")
                            continue
                        if command == "capture_start":
                            if capture_active:
                                continue
                            capture.start(self.settings.capture_interface, self.settings.capture_filter)
                            capture_active = True
                            self.capture_state.emit(True)
                            self.status.emit("Starting passive capture…")
                        elif command == "capture_stop":
                            capture.stop()
                            capture_active = False
                            self.capture_state.emit(False)
                            self.status.emit("Packet capture stopped")
                        elif command == "proxy_start":
                            if proxy.server is not None:
                                continue
                            proxy.start()
                            try:
                                windows_proxy.start(self.settings.trusted_domains if self.settings.domain_exception_mode == "bypass" else [])
                            except Exception:
                                proxy.stop()
                                raise
                            self.proxy_state.emit(True)
                            self.status.emit("Windows proxy enabled automatically on 127.0.0.1:8890 for the current user")
                        elif command == "proxy_stop":
                            windows_proxy.stop()
                            proxy.stop()
                            self.proxy_state.emit(False)
                            self.status.emit("Proxy stopped; previous Windows proxy configuration restored or external changes preserved")
                    except Exception as error:
                        self.status.emit(f"Collector could not start/stop: {error}. For capture, check Npcap, interface and permissions.")
                        if isinstance(command, str) and command.startswith("capture"):
                            capture_active = False
                            self.capture_state.emit(False)
                            capture = PacketCapture(self.receive)
                        else:
                            self.proxy_state.emit(proxy.server is not None)
                if capture_active:
                    try:
                        capture.check()
                    except Exception as error:
                        self.status.emit(f"Capture unavailable: {error}. Install Npcap and check interface/permissions.")
                        capture_active = False
                        self.capture_state.emit(False)
                        capture = PacketCapture(self.receive)
                if time.monotonic() >= next_sample:
                    rows = collector.collect()
                    self.processes.emit(rows)
                    self.observations.emit(rows)
                    connections = collector.connections()
                    self.connections.emit(connections)
                    self.observations.emit([
                        Observation(
                            "connection",
                            f"{row['protocol']}:{row['local_ip']}:{row['local_port']}"
                            f"->{row['remote_ip']}:{row['remote_port']}",
                            row,
                            source="psutil.net_connections",
                        )
                        for row in connections
                    ])
                    if collector.warnings:
                        self.status.emit(" ".join(collector.warnings))
                    next_sample = time.monotonic() + self.settings.interval_seconds
                batch = []
                for _ in range(500):
                    try:
                        batch.append(self.events.get_nowait())
                    except Empty:
                        break
                if batch:
                    self.observations.emit(batch)
                if self.dropped:
                    self.status.emit(f"Capture overloaded: {self.dropped} observations dropped. Narrow the BPF filter.")
                self.msleep(100)
        except Exception as error:
            self.failed = True
            self.status.emit(f"Monitoring stopped: {type(error).__name__}: {error}")
        finally:
            try:
                windows_proxy.stop()
            except Exception as error:
                self.status.emit(f"Windows proxy restore failed: {error}. Restart Sentinel or use --restore-proxy to retry recovery.")
                if windows_proxy.backend:
                    windows_proxy.backend.release()
            for component in (capture, proxy):
                try:
                    component.stop()
                except Exception:
                    pass
            self.capture_state.emit(False)
            self.proxy_state.emit(False)


class TaskWorker(QThread):
    result = pyqtSignal(object)
    error = pyqtSignal(str)
    progress = pyqtSignal(list)

    def __init__(self, function):
        super().__init__()
        self.function = function

    def run(self):
        try:
            self.result.emit(self.function(self))
        except Exception as error:
            self.error.emit(f"{type(error).__name__}: {error}")
