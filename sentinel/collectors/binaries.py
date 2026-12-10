"""Read-only PE inspection, SHA-256 and Windows Authenticode verification."""
import base64
from collections import OrderedDict
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from ..models import Observation
from .processes import path_flags

MAX_BINARY_BYTES = 256 * 1024 * 1024


def authenticode(path: Path) -> dict:
    if os.name != "nt":
        return {"signature": "Unavailable", "signer": "", "signature_note": "Authenticode requires Windows"}
    # The path travels as data in an environment variable, never as PowerShell source.
    script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $s=Get-AuthenticodeSignature -LiteralPath $env:SENTINEL_BINARY -ErrorAction Stop; @{signature=$s.Status.ToString(); signer=$s.SignerCertificate.Subject} | ConvertTo-Json -Compress"
    powershell_home = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0"
    command = [str(powershell_home / "powershell.exe"), "-NoProfile", "-NonInteractive", "-EncodedCommand",
               base64.b64encode(script.encode("utf-16le")).decode("ascii")]
    environment = dict(os.environ, SENTINEL_BINARY=str(path))
    # A parent pwsh session can export a PS7 module path incompatible with Windows PS5.
    environment["PSModulePath"] = str(powershell_home / "Modules")
    try:
        result = subprocess.run(command, capture_output=True, timeout=20, env=environment,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=True)
        raw = json.loads(result.stdout.decode("utf-8-sig"))
        return {"signature": str(raw["signature"]), "signer": raw.get("signer") or ""}
    except (subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
        return {"signature": "Unknown", "signer": "", "signature_note": f"Signature verification unavailable: {type(error).__name__}"}


class BinaryInspector:
    def __init__(self, signature_provider=authenticode):
        self.signature_provider = signature_provider
        self.cache = OrderedDict()

    def inspect(self, filename: str) -> Observation:
        path = Path(filename).resolve(strict=True)
        before = path.stat()
        if not path.is_file():
            raise ValueError("Choose a regular executable file")
        key = (str(path), before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        if key in self.cache:
            self.cache.move_to_end(key)
            return self.cache[key]
        if before.st_size > MAX_BINARY_BYTES:
            raise ValueError("Binary exceeds the 256 MiB inspection limit")
        digest = hashlib.sha256()
        consumed = 0
        with path.open("rb") as source:
            header = source.read(64)
            digest.update(header)
            consumed += len(header)
            pe_offset = struct.unpack_from("<I", header, 60)[0] if len(header) >= 64 and header[:2] == b"MZ" else -1
            source.seek(pe_offset if 0 <= pe_offset <= before.st_size - 4 else 0)
            is_pe = pe_offset >= 64 and source.read(4) == b"PE\x00\x00"
            source.seek(len(header))
            while chunk := source.read(1024 * 1024):
                consumed += len(chunk)
                if consumed > MAX_BINARY_BYTES:
                    raise ValueError("Binary grew beyond inspection limit")
                digest.update(chunk)
        signature = self.signature_provider(path)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("File changed during inspection; retry")
        data = dict(path=str(path), name=path.name, size_bytes=before.st_size,
                    sha256=digest.hexdigest(), is_pe=is_pe, **signature,
                    **path_flags(path.name, str(path)))
        observation = Observation("binary", str(path), data, source="binary.inspection")
        self.cache[key] = observation
        while len(self.cache) > 256:
            self.cache.popitem(last=False)
        return observation
