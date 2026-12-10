"""Per-user WinINet proxy lease with restore, crash journal and process ownership.

The backend is replaceable for tests. No Windows settings are touched on import.
"""
import ctypes
from ctypes import wintypes
import hashlib
import getpass
import json
import os
from pathlib import Path
from .config import data_directory
from .domains import normalize_domain


class WinInetBackend:
    def __init__(self):
        if os.name != "nt":
            raise OSError("Automatic Windows proxy configuration requires Windows")
        class Value(ctypes.Union):
            _fields_ = [("number", wintypes.DWORD), ("text", ctypes.c_void_p), ("time", wintypes.FILETIME)]
        class Option(ctypes.Structure):
            _fields_ = [("option", wintypes.DWORD), ("value", Value)]
        class Options(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("connection", wintypes.LPWSTR),
                        ("count", wintypes.DWORD), ("error", wintypes.DWORD), ("options", ctypes.POINTER(Option))]
        self.Option, self.Options = Option, Options
        self.internet = ctypes.WinDLL("wininet", use_last_error=True)
        for name in ("InternetQueryOptionW", "InternetSetOptionW"):
            function = getattr(self.internet, name)
            function.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p if name == "InternetQueryOptionW" else wintypes.DWORD]
            function.restype = wintypes.BOOL
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.GlobalFree.argtypes = [ctypes.c_void_p]
        self.kernel.GlobalFree.restype = ctypes.c_void_p
        self.kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel.CreateMutexW.restype = wintypes.HANDLE
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel.CloseHandle.restype = wintypes.BOOL
        self.handle = None

    def acquire(self):
        identity = hashlib.sha256(getpass.getuser().casefold().encode()).hexdigest()[:24]
        ctypes.set_last_error(0)
        handle = self.kernel.CreateMutexW(None, False, "Local\\SentinelDeskProxy-" + identity)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if ctypes.get_last_error() == 183:
            self.kernel.CloseHandle(handle)
            raise OSError("Another Sentinel Desk process owns the Windows proxy")
        self.handle = handle

    def release(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None

    def _options(self):
        options = (self.Option * 4)()
        for entry, number in zip(options, (1, 2, 3, 4)):
            entry.option = number
        group = self.Options(ctypes.sizeof(self.Options), None, 4, 0, options)
        return options, group

    def read(self):
        options, group = self._options()
        size = wintypes.DWORD(ctypes.sizeof(group))
        if not self.internet.InternetQueryOptionW(None, 75, ctypes.byref(group), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        result = {"flags": int(options[0].value.number)}
        for key, entry in zip(("server", "bypass", "pac"), options[1:]):
            pointer = entry.value.text
            try:
                result[key] = ctypes.wstring_at(pointer) if pointer else ""
            finally:
                if pointer:
                    self.kernel.GlobalFree(pointer)
        return result

    def write(self, state):
        options, group = self._options()
        options[0].value.number = state["flags"]
        buffers = [ctypes.create_unicode_buffer(state[key]) for key in ("server", "bypass", "pac")]
        for entry, buffer in zip(options[1:], buffers):
            entry.value.text = ctypes.cast(buffer, ctypes.c_void_p).value
        if not self.internet.InternetSetOptionW(None, 75, ctypes.byref(group), ctypes.sizeof(group)):
            raise ctypes.WinError(ctypes.get_last_error())
        for flag in (39, 37):
            if not self.internet.InternetSetOptionW(None, flag, None, 0):
                raise ctypes.WinError(ctypes.get_last_error())


class WindowsProxyManager:
    def __init__(self, backend=None, journal: Path | None = None):
        self.backend = backend
        self.journal = journal if journal is not None else data_directory() / "proxy-lease.json"
        self.lease = None

    def _backend(self):
        if self.backend is None:
            self.backend = WinInetBackend()
        return self.backend

    def _save(self):
        self.journal.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.journal.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.lease, indent=2), encoding="utf-8")
        temporary.replace(self.journal)

    def _clear(self):
        self.journal.unlink(missing_ok=True)
        self.lease = None

    @staticmethod
    def restoration(lease, current):
        if current == lease["applied"]:
            return lease["before"]
        if all(current[key] == lease["applied"][key] for key in ("flags", "server", "pac")):
            # An external bypass edit must survive, but must not leave a stopped
            # loopback listener configured as the Windows proxy.
            return dict(lease["before"], bypass=current["bypass"])
        return None

    def recover(self):
        if not self.journal.exists():
            return False
        backend = self._backend()
        backend.acquire()
        try:
            lease = json.loads(self.journal.read_text(encoding="utf-8"))
            if not isinstance(lease, dict) or not {"before", "applied"} <= lease.keys():
                raise ValueError("Invalid proxy recovery journal; preserve it for manual recovery")
            self._validate_state(lease["before"])
            self._validate_state(lease["applied"])
            restoration = self.restoration(lease, backend.read())
            if restoration is not None:
                backend.write(restoration)
            # Preserve settings changed independently since the crash.
            self._clear()
            return True
        finally:
            backend.release()

    @staticmethod
    def _validate_state(state):
        required = {"flags", "server", "bypass", "pac"}
        if not isinstance(state, dict) or set(state) != required:
            raise ValueError("Invalid proxy recovery state; preserve it for manual recovery")
        if (isinstance(state["flags"], bool) or not isinstance(state["flags"], int)
                or not 0 <= state["flags"] <= 0xFFFFFFFF):
            raise ValueError("Invalid proxy flags in recovery state; preserve it for manual recovery")
        if any(not isinstance(state[key], str) or len(state[key]) > 32767
               for key in ("server", "bypass", "pac")):
            raise ValueError("Invalid proxy text in recovery state; preserve it for manual recovery")

    def start(self, domains=(), port=8890):
        if self.lease:
            raise RuntimeError("Windows proxy lease is already active")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Proxy port must be between 1 and 65535")
        self.recover()
        backend = self._backend()
        backend.acquire()
        try:
            before = backend.read()
            self._validate_state(before)
            if "127.0.0.1:8890" in before["server"] and before["flags"] & 2:
                raise OSError("Windows already points to Sentinel's proxy but no recovery journal exists. Restore the previous Windows proxy configuration first.")
            applied = dict(flags=3, server=f"http=127.0.0.1:{port};https=127.0.0.1:{port}",
                           bypass=self.bypass(before["bypass"], domains), pac="")
            self.lease = {"before": before, "applied": applied}
            self._save()
            try:
                backend.write(applied)
                if backend.read() != applied:
                    raise OSError("Windows did not accept the requested proxy configuration; check organizational proxy policy")
            except Exception:
                backend.write(before)
                self._clear()
                raise
        except Exception:
            backend.release()
            raise

    @staticmethod
    def bypass(original, domains):
        entries = [s.strip() for s in original.split(";") if s.strip()]
        entries += ["localhost", "127.0.0.1", "[::1]"]
        entries += [normalize_domain(domain) for domain in domains]
        return ";".join(dict.fromkeys(entries))

    def update_domains(self, domains):
        if not self.lease:
            return
        backend = self._backend()
        if backend.read() != self.lease["applied"]:
            raise OSError("Windows proxy settings changed outside Sentinel; stop and restart the proxy before updating exceptions")
        previous = dict(self.lease["applied"])
        self.lease["applied"]["bypass"] = self.bypass(self.lease["before"]["bypass"], domains)
        try:
            self._save()
        except Exception:
            self.lease["applied"] = previous
            raise
        try:
            backend.write(self.lease["applied"])
        except Exception:
            backend.write(previous)
            self.lease["applied"] = previous
            self._save()
            raise

    def stop(self):
        if not self.lease:
            return
        backend = self._backend()
        try:
            restoration = self.restoration(self.lease, backend.read())
            if restoration is not None:
                backend.write(restoration)
            self._clear()
        finally:
            if self.lease is None:
                backend.release()
