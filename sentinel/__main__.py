"""python -m sentinel [--demo | --scan PATH | --pcap PATH]."""
import argparse
import json
import os
from pathlib import Path
import sys
from .config import Settings
from .service import InspectionService


def main():
    parser = argparse.ArgumentParser(description="Sentinel Desk — Windows host and passive packet inspection")
    parser.add_argument("--demo", action="store_true", help="Open the UI with synthetic data and no live monitoring")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--scan", metavar="FILE", help="Inspect a binary and print JSON; no GUI needed")
    mode.add_argument("--pcap", metavar="FILE", help="Inspect a PCAP and print a JSON findings report")
    parser.add_argument("--rules", default="", help="Custom rules JSON")
    parser.add_argument("--tenant", help="Local tenant ID (GUI, or explicit tenant history for headless scans)")
    parser.add_argument("--data-dir", help="Use a separate local data directory")
    parser.add_argument("--output", help="JSON output path for headless commands; use with the windowed EXE")
    parser.add_argument("--restore-proxy", action="store_true", help="Recover Windows proxy settings from an interrupted Sentinel session")
    parser.add_argument("--self-test", metavar="REPORT", help="Verify packaged dependencies and render the demo without changing proxy settings")
    parser.add_argument("--startup-check", metavar="REPORT", help="Open and close the normal desktop, writing a diagnostic report (requires --data-dir)")
    args = parser.parse_args()
    try:
        if args.data_dir:
            os.environ["SENTINEL_DATA_DIR"] = str(Path(args.data_dir).resolve())
        if args.startup_check and not args.data_dir:
            raise ValueError("Use --data-dir with --startup-check to isolate diagnostic tenant data")
        if args.self_test:
            from .selftest import run
            return run(args.self_test)
        def output(result):
            serialized = json.dumps(result, indent=2)
            if args.output:
                Path(args.output).write_text(serialized, encoding="utf-8")
            elif sys.stdout is not None:
                print(serialized)
            else:
                raise ValueError("Use --output FILE for headless commands in the windowed EXE")
        if args.restore_proxy:
            from .windows_proxy import WindowsProxyManager
            output({"recovered": WindowsProxyManager().recover()})
            return 0
        settings = Settings.load()
        if args.rules:
            settings.rules_path = args.rules
        service = InspectionService(settings)
        repository = None
        if args.tenant and (args.scan or args.pcap):
            from .tenants import TenantRepository
            repository = TenantRepository()
            settings = repository.settings(args.tenant)
            if args.rules:
                settings.rules_path = args.rules
            service = InspectionService(settings, repository, args.tenant)
        if args.scan:
            from .collectors.binaries import BinaryInspector
            observation = BinaryInspector().inspect(args.scan)
            service.ingest(observation)
            output({"binary": observation.data, "tenant_id": service.tenant_id, "findings": [f.to_dict() for f in service.store.findings.values()]})
        elif args.pcap:
            from .collectors.packets import read_pcap
            count = read_pcap(args.pcap, service.ingest)
            output({"packets_read": count, "limit": 100000, "tenant_id": service.tenant_id,
                    "findings": [f.to_dict() for f in service.store.findings.values()]})
        else:
            from PyQt6.QtWidgets import QApplication
            from .ui.window import MainWindow
            from PyQt6.QtCore import QLockFile
            from .config import data_directory
            application = QApplication([])
            application.setApplicationName("Sentinel Desk")
            lock = None
            if not args.demo:
                data_directory().mkdir(parents=True, exist_ok=True)
                lock = QLockFile(str(data_directory() / "desktop.lock"))
                lock.setStaleLockTime(0)
                if not lock.tryLock(0):
                    raise ValueError("Sentinel Desk is already open for this data directory")
                from .windows_proxy import WindowsProxyManager
                WindowsProxyManager().recover()
                from .tenants import TenantRepository
                repository = TenantRepository()
                repository.interrupt_sessions()
                tenant_id = args.tenant or repository.default_tenant(settings)
                settings = repository.settings(tenant_id)
                if repository.profile(tenant_id)["status"] != "active":
                    raise ValueError("Select an active tenant")
                if args.rules:
                    settings.rules_path = args.rules
                service = InspectionService(settings, repository, tenant_id)
            window = MainWindow(settings, service, demo=args.demo)
            window.show()
            if args.startup_check:
                from PyQt6.QtCore import QTimer
                def complete_startup_check():
                    destination = Path(args.startup_check)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    rendered = window.grab().save(str(destination.with_suffix(".png")))
                    destination.write_text(json.dumps({"ok": rendered, "platform": application.platformName(),
                                                       "tenant_id": service.tenant_id, "qt_loaded_before_collectors": True,
                                                       "proxy_settings_changed": False}, indent=2), encoding="utf-8")
                    window.close()
                QTimer.singleShot(250, complete_startup_check)
            try:
                return application.exec()
            finally:
                if repository:
                    repository.close()
                if lock:
                    lock.unlock()
    except (OSError, ValueError, TypeError, ImportError) as error:
        if sys.stderr is None:
            raise RuntimeError(str(error)) from error
        parser.exit(1, f"Sentinel Desk: {error}\nInstall dependencies with: python -m pip install -e .\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
