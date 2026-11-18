"""Build a standalone Windows EXE with the interpreter running this script."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import importlib.util
from build_support import build_environment, validate_binaries


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--onedir", action="store_true", help="Build an EXE plus dependency folder instead of a single file")
    parser.add_argument("--clean", action="store_true", help="Rebuild PyInstaller's analysis and package caches")
    parser.add_argument("--dist-dir", help="Alternate output directory")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Build the Windows EXE on Windows")
    root = Path(__file__).resolve().parents[1]
    distribution = Path(args.dist_dir).resolve() if args.dist_dir else root / "dist"
    qt_spec = importlib.util.find_spec("PyQt6")
    if qt_spec is None:
        parser.error("Install the application dependencies before compiling")
    qt_bin = Path(next(iter(qt_spec.submodule_search_locations))) / "Qt6" / "bin"
    command = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--windowed", "--noupx",
               "--onedir" if args.onedir else "--onefile", "--name", "SentinelDesk",
               "--distpath", str(distribution), "--workpath", str(root / "build"),
               "--specpath", str(root / "build"), "--paths", str(root),
               "--collect-submodules", "scapy", "--collect-data", "scapy",
               "--add-data", str(root / "sentinel" / "default_rules.json") + ":sentinel",
               str(root / "sentinel_launcher.py")]
    if args.clean:
        command.insert(3, "--clean")
    # Ship the matching wheel-provided compiler runtimes at the bundle root,
    # where Python and Qt agree on one version instead of loading mixed copies.
    for runtime in sorted(qt_bin.glob("*140*.dll")):
        command[-1:-1] = ["--add-binary", str(runtime) + ":."]
    environment = build_environment(root, qt_bin)
    subprocess.run(command, cwd=root, env=environment, check=True)
    validate_binaries(root / "build" / "SentinelDesk" / "Analysis-00.toc")
    target = distribution / ("SentinelDesk/SentinelDesk.exe" if args.onedir else "SentinelDesk.exe")
    print(f"Built {target}")


if __name__ == "__main__":
    main()
