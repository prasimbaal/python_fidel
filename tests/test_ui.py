import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from pathlib import Path
import tempfile
import time
import unittest
try:
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtGui import QFontDatabase
    from sentinel.ui.window import MainWindow
    from sentinel.config import Settings
    from sentinel.models import EvidenceReference, InvestigationContext
    HAS_QT = True
except ImportError:
    HAS_QT = False


@unittest.skipUnless(HAS_QT, "PyQt6 not installed")
class DesktopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        if not QFontDatabase.families() and os.name == "nt":
            for name in ("segoeui.ttf", "segoeuib.ttf", "seguisb.ttf"):
                QFontDatabase.addApplicationFont(str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Fonts" / name))

    def test_demo_filter_selection_and_render(self):
        window = MainWindow(Settings(), demo=True)
        window.show()
        self.app.processEvents()
        self.assertEqual(window.finding_table.rowCount(), 4)
        self.assertEqual(window.finding_table.item(0, 0).text(), "high")
        self.assertIn("Evidence", window.details.toPlainText())
        window.category.setCurrentText("performance")
        window.refresh()
        self.assertEqual(window.finding_table.rowCount(), 2)
        window.receive_connections([dict(pid=None, protocol="UDP", status="NONE", local_ip="127.0.0.1", local_port=53, remote_ip="", remote_port=0),
                                    dict(pid=42, protocol="TCP", status="LISTEN", local_ip="127.0.0.1", local_port=80, remote_ip="", remote_port=0)])
        window.connection_table.sortItems(0, Qt.SortOrder.AscendingOrder)
        with tempfile.TemporaryDirectory() as directory:
            self.assertTrue(window.grab().save(str(Path(directory) / "screen.png")))
        window.close()

    def test_investigation_provenance_is_visible_in_finding_details(self):
        window = MainWindow(Settings(), demo=True)
        try:
            finding = window.selected_finding()
            finding.investigation = InvestigationContext(
                context_id="context-1", tenant_id=None,
                process_identity="pid:42:created_us:1000000",
                ancestry=["pid:1:created_us:100000"],
                evidence=[EvidenceReference(
                    observation_id="event-1", kind="process", subject="process",
                    timestamp="2026-01-01T00:00:00+00:00",
                    source="psutil.process_iter", relationship="primary",
                )],
                window_seconds=30,
            )
            window.show_finding()
            details = window.details.toPlainText()
            self.assertIn("Investigation context", details)
            self.assertIn("psutil.process_iter", details)
            self.assertIn("pid:1:created_us:100000", details)
        finally:
            window.close()

    def test_monitor_worker_stops_without_destroying_a_running_thread(self):
        from unittest.mock import patch
        from sentinel.models import Observation
        class Collector:
            warnings = []
            def collect(self):
                return [Observation("process", "42:1", dict(pid=42, name="test.exe", path="", cpu_percent=1, cpu_ready=True, rss_mb=64))]
            def connections(self): return []
        # Live OS collection has its own adapter test. This checks actual Qt threads
        # without making their shutdown depend on how many Windows processes exist.
        with patch("sentinel.ui.workers.ProcessCollector", Collector):
            window = MainWindow(Settings(interval_seconds=1))
            try:
                window.toggle_monitor()
                deadline = time.monotonic() + 8
                while not window.latest_processes and time.monotonic() < deadline:
                    self.app.processEvents()
                    time.sleep(0.02)
                self.assertTrue(window.latest_processes)
            finally:
                window.close()
                deadline = time.monotonic() + 8
                while (window.monitor.isRunning() or window.binary_worker.isRunning()) and time.monotonic() < deadline:
                    self.app.processEvents()
                    time.sleep(0.02)
                self.assertFalse(window.monitor.isRunning())
                self.assertFalse(window.binary_worker.isRunning())
                self.app.processEvents()
                window.close()

    def test_tenant_switch_restores_history_and_keeps_domain_policy_separate(self):
        from sentinel.tenants import TenantRepository
        from sentinel.service import InspectionService
        from sentinel.models import Observation
        with tempfile.TemporaryDirectory() as directory:
            repository = TenantRepository(Path(directory) / "tenants.sqlite3")
            first, second = repository.create("Tenant A"), repository.create("Tenant B")
            window = MainWindow(Settings(), InspectionService(Settings(), repository, first))
            window.domain_panel.entry.setText("example.com")
            window.domain_panel.add()
            window.ingest([Observation("process", "42:1", dict(high_cpu_samples=3))])
            self.assertEqual(repository.settings(first).trusted_domains, ["example.com"])
            window.tenant_selector.setCurrentIndex(window.tenant_selector.findData(second))
            self.assertEqual(window.tenant_id, second)
            self.assertFalse(window.service.store.findings)
            self.assertEqual(window.settings.trusted_domains, [])
            window.tenant_selector.setCurrentIndex(window.tenant_selector.findData(first))
            self.assertEqual(len(window.service.store.findings), 1)
            self.assertEqual(window.domain_panel.table.item(0, 0).text(), "example.com")
            self.assertFalse(window.ai_button.isEnabled())
            window.close()
            repository.close()


if __name__ == "__main__":
    unittest.main()
