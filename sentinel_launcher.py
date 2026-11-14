"""PyInstaller entry point; windowed startup errors have a visible explanation."""
import multiprocessing
import os
from pathlib import Path
import sys
import traceback


def show_error_dialog(message):
    """Qt cannot be used to report that Qt itself failed to load."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        display = ctypes.WinDLL("user32", use_last_error=True).MessageBoxW
        display.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
        display.restype = ctypes.c_int
        display(None, message, "Sentinel Desk could not start", 0x10)
    elif sys.stderr:
        print(message, file=sys.stderr)


def report_startup_error(error):
    from sentinel.config import data_directory
    log = data_directory() / "startup-error.txt"
    try:
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(traceback.format_exc(), encoding="utf-8")
        detail = f"Details: {log}"
    except OSError as log_error:
        detail = f"The startup log could not be saved: {log_error}"
    # Automated checks report errors as JSON and exit, without a blocking dialog.
    for flag in ("--self-test", "--startup-check"):
        if flag in sys.argv:
            import json
            try:
                report = Path(sys.argv[sys.argv.index(flag) + 1])
                report.parent.mkdir(parents=True, exist_ok=True)
                report.write_text(json.dumps({"ok": False, "error": str(error), "log": str(log)}, indent=2), encoding="utf-8")
            except (OSError, IndexError):
                pass
            return
    show_error_dialog(f"{error}\n\n{detail}")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    try:
        from sentinel.__main__ import main
        raise SystemExit(main())
    except Exception as error:
        report_startup_error(error)
        raise SystemExit(1)
