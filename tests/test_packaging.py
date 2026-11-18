import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import sentinel_launcher


spec = importlib.util.spec_from_file_location("sentinel_build_support", Path(__file__).resolve().parents[1] / "scripts" / "build_support.py")
support = importlib.util.module_from_spec(spec)
spec.loader.exec_module(support)


class PackagingTests(unittest.TestCase):
    def test_build_does_not_search_unrelated_tool_directories(self):
        environment = support.build_environment(Path("build-root"), Path("qt-bin"),
            {"PATH": "unrelated-vendor-runtime", "PYTHONPATH": "foreign-packages", "QT_PLUGIN_PATH": "foreign-plugins", "SystemRoot": r"C:\Windows"})
        self.assertNotIn("unrelated-vendor-runtime", environment["PATH"])
        self.assertNotIn("PYTHONPATH", environment)
        self.assertNotIn("QT_PLUGIN_PATH", environment)
        self.assertEqual(environment["PYTHONNOUSERSITE"], "1")
        self.assertIn("qt-bin", environment["PATH"])

    def test_build_rejects_vendor_icu_and_os_crt_in_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Analysis-00.toc"
            for dll in ("icuuc.dll", "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll"):
                path.write_text(repr(([(dll, "vendor/" + dll, "BINARY")],)), encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    support.validate_binaries(path)
            path.write_text(repr(([('PyQt6/Qt6/bin/Qt6Widgets.dll', 'wheel/Qt6Widgets.dll', 'BINARY')],)), encoding="utf-8")
            support.validate_binaries(path)

    def test_qt_failure_can_be_reported_without_importing_qt(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"SENTINEL_DATA_DIR": directory}):
            with patch.object(sys, "argv", ["SentinelDesk.exe"]), patch.object(sentinel_launcher, "show_error_dialog") as display:
                try:
                    raise ImportError("DLL load failed while importing QtWidgets")
                except ImportError as error:
                    sentinel_launcher.report_startup_error(error)
                self.assertIn("QtWidgets", (Path(directory) / "startup-error.txt").read_text())
                display.assert_called_once()

    def test_failed_packaged_check_writes_json_instead_of_blocking(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"SENTINEL_DATA_DIR": directory}):
            report = Path(directory) / "check.json"
            with patch.object(sys, "argv", ["SentinelDesk.exe", "--startup-check", str(report)]), patch.object(sentinel_launcher, "show_error_dialog") as display:
                try:
                    raise ImportError("QtWidgets failed")
                except ImportError as error:
                    sentinel_launcher.report_startup_error(error)
                self.assertFalse(json.loads(report.read_text())["ok"])
                display.assert_not_called()
