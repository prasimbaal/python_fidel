"""Keep packaged native dependencies independent of the developer's tool PATH."""
import ast
import os
from pathlib import Path, PureWindowsPath
import sys


def build_environment(root, qt_bin, source=None):
    environment = dict(os.environ if source is None else source)
    windows = Path(environment.get("SystemRoot", r"C:\Windows"))
    locations = [Path(qt_bin), Path(sys.executable).parent, Path(sys.base_prefix),
                 Path(sys.base_prefix) / "DLLs", windows / "System32", windows,
                 windows / "System32" / "Wbem"]
    environment["PATH"] = os.pathsep.join(dict.fromkeys(str(p) for p in locations))
    for key in ("PYTHONPATH", "PYTHONHOME", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "QML2_IMPORT_PATH", "QT_QPA_PLATFORM"):
        environment.pop(key, None)
    environment["PYTHONNOUSERSITE"] = "1"
    environment["PYINSTALLER_CONFIG_DIR"] = str(Path(root) / ".tmp" / "pyinstaller-cache")
    return environment


def validate_binaries(toc_path):
    toc = ast.literal_eval(Path(toc_path).read_text(encoding="utf-8"))
    forbidden = []
    for group in toc:
        if not isinstance(group, list):
            continue
        for item in group:
            if not isinstance(item, tuple) or len(item) != 3 or item[2] != "BINARY":
                continue
            name = PureWindowsPath(item[0]).name.lower()
            if name in {"icu.dll", "icuuc.dll", "ucrtbase.dll"} or name.startswith("api-ms-win-"):
                forbidden.append(f"{item[0]} from {item[1]}")
    if forbidden:
        raise RuntimeError("The bundle includes Windows system DLLs from the build environment; do not distribute it:\n" + "\n".join(forbidden))
