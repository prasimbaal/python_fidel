"""Desktop presentation. Detection, collection and AI logic live outside the UI."""
from dataclasses import replace
import json
import socket
import sqlite3
from pathlib import Path
from datetime import datetime
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QDialogButtonBox,
    QDoubleSpinBox, QFileDialog, QFormLayout, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QInputDialog,
    QSplitter, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)
from ..collectors.binaries import BinaryInspector
from ..collectors.packets import interfaces, read_pcap
from ..config import data_directory
from ..models import Observation
from ..service import InspectionService
from .workers import BinaryWorker, MonitorWorker, TaskWorker
from .profiles import DomainPanel, TenantPanel

COLORS = {"critical": "#ff6b85", "high": "#ff8b77", "medium": "#efc36a", "low": "#75c8ea", "info": "#a9b7cc"}
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
STYLE = """
QMainWindow, QDialog { background: #101721; color: #e6edf6; }
QWidget { color: #dce5f2; font-family: 'Segoe UI'; font-size: 10pt; }
QLabel#eyebrow { color: #6fdbbe; font-size: 9pt; font-weight: 700; }
QLabel#title { font-size: 27pt; font-weight: 700; color: #f1f5fc; }
QLabel#muted { color: #94a6bb; }
QLabel#card { background: #1b2838; border: 1px solid #2b3c50; border-radius: 9px; padding: 15px; font-size: 12pt; }
QPushButton { background: #26384d; border: 1px solid #3b536d; border-radius: 5px; padding: 8px 13px; }
QPushButton:hover { background: #354e69; }
QPushButton:disabled { color: #6b7e92; background: #1c2836; }
QPushButton#primary { background: #247c69; border-color: #35a28a; font-weight: 600; }
QLineEdit, QComboBox, QDoubleSpinBox, QPlainTextEdit { background: #152131; border: 1px solid #34465b; border-radius: 4px; padding: 6px; selection-background-color: #247c69; }
QComboBox QAbstractItemView { background-color: #152131; color: #dce5f2; selection-background-color: #247c69; selection-color: #ffffff; }
QTableWidget { background: #152131; alternate-background-color: #182637; border: 1px solid #2a3d53; gridline-color: #26384b; selection-background-color: #294e62; }
QHeaderView::section { background: #213247; border: 0; border-bottom: 1px solid #38506a; padding: 9px; font-weight: 600; }
QTabWidget::pane { border: 0; padding-top: 12px; }
QTabBar::tab { background: #172333; padding: 11px 20px; border-bottom: 2px solid #172333; }
QTabBar::tab:selected { color: #7cdec4; border-bottom: 2px solid #55c8a7; }
QStatusBar { background: #162131; }
QCheckBox { padding: 6px; }
QToolTip { background: #26384d; color: #ffffff; border: 1px solid #789; }
"""


class NumericItem(QTableWidgetItem):
    def __lt__(self, other):
        first, second = self.data(Qt.ItemDataRole.UserRole), other.data(Qt.ItemDataRole.UserRole)
        a = (0, first) if isinstance(first, (int, float)) else (1, str(first).casefold())
        b = (0, second) if isinstance(second, (int, float)) else (1, str(second).casefold())
        return a < b


def table(headers):
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    widget.setAlternatingRowColors(True)
    widget.verticalHeader().hide()
    widget.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    widget.horizontalHeader().setStretchLastSection(True)
    widget.setSortingEnabled(True)
    return widget


def populate(widget, rows, keys=None):
    selected_key = None
    row = widget.currentRow()
    if row >= 0 and widget.item(row, 0):
        selected_key = widget.item(row, 0).data(Qt.ItemDataRole.UserRole + 1)
    widget.setSortingEnabled(False)
    widget.setRowCount(len(rows))
    for i, values in enumerate(rows):
        for j, value in enumerate(values):
            item = NumericItem(str(value))
            item.setData(Qt.ItemDataRole.UserRole, value)
            if j == 0 and keys:
                item.setData(Qt.ItemDataRole.UserRole + 1, keys[i])
            if str(value) in COLORS:
                item.setForeground(QColor(COLORS[str(value)]))
                item.setData(Qt.ItemDataRole.UserRole, SEVERITY_ORDER[str(value)])
            widget.setItem(i, j, item)
    widget.setSortingEnabled(True)
    if keys and selected_key in keys:
        for i in range(widget.rowCount()):
            if widget.item(i, 0).data(Qt.ItemDataRole.UserRole + 1) == selected_key:
                widget.selectRow(i)
                break


class SettingsDialog(QDialog):
    def __init__(self, settings, parent):
        super().__init__(parent)
        self.setWindowTitle("Sentinel Desk settings")
        self.resize(650, 530)
        layout = QVBoxLayout(self)
        note = QLabel("Changes apply when monitoring next starts. Exact path exclusions apply to host observations.")
        note.setWordWrap(True)
        layout.addWidget(note)
        form = QFormLayout()
        self.interval = QDoubleSpinBox()
        self.interval.setRange(1, 3600)
        self.interval.setValue(settings.interval_seconds)
        self.interval.setSuffix(" seconds")
        self.fields = {}
        form.addRow("Sample interval", self.interval)
        for field, label in [("rules_path", "Rules JSON (blank = built-in)"), ("capture_interface", "Capture interface ID (blank = default)"),
                             ("capture_filter", "Capture BPF filter")]:
            entry = QLineEdit(getattr(settings, field))
            self.fields[field] = entry
            form.addRow(label, entry)
        self.exclusions = QPlainTextEdit("\n".join(settings.excluded_paths))
        self.exclusions.setMaximumHeight(80)
        form.addRow("Excluded executable paths (one per line)", self.exclusions)
        self.disabled = QLineEdit(", ".join(settings.disabled_rules))
        form.addRow("Disabled rule IDs (comma separated)", self.disabled)
        layout.addLayout(form)
        layout.addWidget(QLabel(f"Tenant profiles: {data_directory() / 'tenants.sqlite3'}\nAI is deferred; this release makes no AI requests."))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.original = settings

    def value(self):
        return replace(self.original, interval_seconds=self.interval.value(),
                       **{name: field.text().strip() for name, field in self.fields.items()},
                       excluded_paths=[line.strip() for line in self.exclusions.toPlainText().splitlines() if line.strip()],
                       disabled_rules=[part.strip() for part in self.disabled.text().split(",") if part.strip()]).validate()


class MainWindow(QMainWindow):
    def __init__(self, settings, service=None, demo=False):
        super().__init__()
        self.settings = settings
        self.service = service or InspectionService(settings)
        self.repository = self.service.repository
        self.tenant_id = self.service.tenant_id
        self.session_id = None
        self.demo = demo
        self.monitor = None
        self.binary_worker = None
        self.task = None
        self.inspector = BinaryInspector()
        self.latest_processes = []
        self.dirty = True
        self.closing = False
        self.capture_active = self.proxy_active = False
        self.setWindowTitle("Sentinel Desk — Host & Network Inspector")
        self.resize(1380, 900)
        self.setMinimumSize(1000, 720)
        self.setStyleSheet(STYLE)
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(28, 23, 28, 15)
        layout.setSpacing(15)
        eyebrow = QLabel("SENTINEL DESK     /     HOST + NETWORK")
        eyebrow.setObjectName("eyebrow")
        layout.addWidget(eyebrow)
        header = QHBoxLayout()
        title = QLabel("Know what’s running.")
        title.setObjectName("title")
        header.addWidget(title)
        header.addStretch()
        header.addWidget(QLabel("Active tenant"))
        self.tenant_selector = QComboBox()
        self.tenant_selector.setMinimumWidth(180)
        self.tenant_selector.setMaximumWidth(260)
        header.addWidget(self.tenant_selector)
        self.settings_button = QPushButton("Settings")
        self.settings_button.clicked.connect(self.edit_settings)
        header.addWidget(self.settings_button)
        layout.addLayout(header)
        description = QLabel("Inspect processes, verify binaries, and review network signals with evidence you can follow.")
        description.setObjectName("muted")
        layout.addWidget(description)
        cards = QHBoxLayout()
        self.cards = []
        for text in ("READY\nMonitoring paused", "PROCESSES\n0 visible", "SECURITY\n0 findings", "PERFORMANCE\n0 findings"):
            card = QLabel(text)
            card.setObjectName("card")
            cards.addWidget(card)
            self.cards.append(card)
        layout.addLayout(cards)
        controls = QHBoxLayout()
        self.start_button = QPushButton("Start monitoring")
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(self.toggle_monitor)
        controls.addWidget(self.start_button)
        self.capture_button = QPushButton("Start packet capture")
        self.capture_button.clicked.connect(self.toggle_capture)
        controls.addWidget(self.capture_button)
        self.proxy_button = QPushButton("Start proxy :8890")
        self.proxy_button.clicked.connect(self.toggle_proxy)
        controls.addWidget(self.proxy_button)
        self.exception_button = QPushButton("Add to exception…")
        self.exception_button.clicked.connect(self.add_selected_domain)
        self.exception_button.setEnabled(False)
        controls.addWidget(self.exception_button)
        controls.addStretch()
        export = QPushButton("Export report")
        export.clicked.connect(self.export)
        controls.addWidget(export)
        layout.addLayout(controls)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs, 1)
        self.build_findings()
        self.process_table = table(["PID", "Process", "CPU % · machine", "Memory MiB", "Executable path / visibility"])
        self.process_table.setColumnWidth(1, 190)
        self.process_table.setColumnWidth(2, 135)
        self.process_table.setColumnWidth(3, 120)
        self.process_table.cellDoubleClicked.connect(self.inspect_process)
        self.tabs.addTab(self.process_table, "Processes · double-click to inspect")
        self.network_table = table(["Protocol", "Source", "Destination", "DNS / HTTP host", "Bytes"])
        for col in (1, 2, 3): self.network_table.setColumnWidth(col, 240)
        self.tabs.addTab(self.network_table, "Packets / proxy")
        self.connection_table = table(["PID", "Protocol", "State", "Local address", "Remote address"])
        self.connection_table.setColumnWidth(3, 290)
        self.tabs.addTab(self.connection_table, "Connections")
        self.build_inspection()
        self.activity = QPlainTextEdit()
        self.activity.setReadOnly(True)
        self.activity.document().setMaximumBlockCount(500)
        self.tabs.addTab(self.activity, "Activity")
        self.domain_panel = DomainPanel(settings)
        self.domain_panel.policy_changed.connect(self.apply_domain_policy)
        self.tabs.addTab(self.domain_panel, "Trusted domains")
        self.tenant_panel = TenantPanel(self.repository, self.tenant_id)
        self.tenant_panel.changed.connect(self.reload_tenants)
        self.tabs.addTab(self.tenant_panel, "Tenants")
        self.reload_tenants()
        self.tenant_selector.currentIndexChanged.connect(self.switch_tenant)
        self.tabs.currentChanged.connect(self.tab_changed)
        footer = QLabel("Passive inspection • TLS stays encrypted • AI deferred • Local tenant profiles work offline and online")
        footer.setObjectName("muted")
        layout.addWidget(footer)
        self.report_status("Demo data — no collectors running" if demo else "Ready. Start monitoring for host checks. Capture requires Npcap on Windows.")
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(800)
        if demo:
            self.load_demo()
        self.update_controls()

    def build_findings(self):
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter findings by title, rule, or subject…")
        self.search.textChanged.connect(self.mark_dirty)
        filters.addWidget(self.search, 1)
        self.category = QComboBox()
        self.category.addItems(["All categories", "security", "performance"])
        self.category.currentTextChanged.connect(self.mark_dirty)
        filters.addWidget(self.category)
        self.severity = QComboBox()
        self.severity.addItems(["All severities", "critical", "high", "medium", "low", "info"])
        self.severity.currentTextChanged.connect(self.mark_dirty)
        filters.addWidget(self.severity)
        layout.addLayout(filters)
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.finding_table = table(["Severity", "Category", "Finding", "Subject", "Repeats"])
        self.finding_table.setColumnWidth(2, 370)
        self.finding_table.setColumnWidth(3, 280)
        self.finding_table.itemSelectionChanged.connect(self.show_finding)
        self.finding_table.sortItems(0, Qt.SortOrder.DescendingOrder)
        splitter.addWidget(self.finding_table)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select a finding to see why it fired, its evidence, and suggested next steps. No findings does not establish that this computer is clean.")
        splitter.addWidget(self.details)
        splitter.setSizes([310, 180])
        layout.addWidget(splitter, 1)
        self.ai_button = QPushButton("AI review — coming in a future release")
        self.ai_button.setEnabled(False)
        layout.addWidget(self.ai_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.tabs.addTab(panel, "Findings")

    def build_inspection(self):
        panel = QWidget()
        layout = QVBoxLayout(panel)
        note = QLabel("Inspect an executable without running it. Review PE structure, SHA-256 and Windows Authenticode status.\nFolder scans include up to 200 EXE, DLL, SYS and SCR files, skip symlinks and stop after 10,000 directory entries.")
        note.setWordWrap(True)
        layout.addWidget(note)
        controls = QHBoxLayout()
        for label, action in [("Inspect binary…", self.choose_binary), ("Scan folder…", self.choose_folder), ("Import PCAP…", self.choose_pcap), ("List capture interfaces", self.list_interfaces)]:
            button = QPushButton(label)
            button.clicked.connect(action)
            controls.addWidget(button)
        self.cancel_button = QPushButton("Cancel task")
        self.cancel_button.clicked.connect(self.cancel_task)
        controls.addWidget(self.cancel_button)
        layout.addLayout(controls)
        self.inspection_output = QPlainTextEdit()
        self.inspection_output.setReadOnly(True)
        self.inspection_output.setPlaceholderText("Binary details and import results appear here. Rules work offline. AI is deferred.")
        layout.addWidget(self.inspection_output, 1)
        self.tabs.addTab(panel, "Inspect / import")

    def mark_dirty(self, *_):
        self.dirty = True

    def report_status(self, message):
        self.statusBar().showMessage(message)
        if message != getattr(self, "last_status", None):
            self.activity.appendPlainText(f"{datetime.now().astimezone().isoformat(timespec='seconds')}  {message}")
            self.last_status = message

    def ingest(self, observations):
        try:
            self.service.ingest_many(observations)
        except (sqlite3.Error, OSError, ValueError) as error:
            self.report_status(f"Tenant history could not be saved: {error}. Monitoring is stopping.")
            if self.monitor:
                self.monitor.requestInterruption()
        self.dirty = True

    def receive_processes(self, rows):
        self.latest_processes = rows
        if self.binary_worker and self.binary_worker.isRunning():
            allowed = [o for o in rows if not self.service.is_excluded(o)]
            self.binary_worker.submit(allowed)
        values = [(o.data["pid"], o.data["name"], o.data["cpu_percent"] if o.data.get("cpu_ready") else "Warming up",
                   o.data["rss_mb"] if o.data.get("memory_known", True) else "Unknown",
                   o.data["path"] or "[Path unavailable — protected process]") for o in rows]
        populate(self.process_table, values, [o.subject for o in rows])
        self.dirty = True

    def receive_connections(self, rows):
        populate(self.connection_table, [(r["pid"] or "—", r["protocol"], r["status"], f"{r['local_ip']}:{r['local_port']}", f"{r['remote_ip']}:{r['remote_port']}" if r["remote_ip"] else "—") for r in rows])

    def refresh(self):
        if not self.dirty:
            return
        self.dirty = False
        findings = list(reversed(self.service.store.findings.values()))
        query = self.search.text().casefold()
        visible = [f for f in findings if (not query or query in (f.title + f.rule_id + f.observation.subject).casefold())
                   and (self.category.currentIndex() == 0 or f.category == self.category.currentText())
                   and (self.severity.currentIndex() == 0 or f.severity == self.severity.currentText())]
        self.finding_table.blockSignals(True)
        populate(self.finding_table, [(f.severity, f.category, f.title, f.observation.subject, f.count) for f in visible], [f.key for f in visible])
        self.finding_table.blockSignals(False)
        self.cards[0].setText(("DEMO\nSynthetic observations" if self.demo else "MONITORING\nHost collector active" if self.monitor and self.monitor.isRunning() else "READY\nMonitoring paused"))
        self.cards[1].setText(f"PROCESSES\n{len(self.latest_processes)} visible")
        self.cards[2].setText(f"SECURITY\n{sum(f.category == 'security' for f in findings)} findings")
        self.cards[3].setText(f"PERFORMANCE\n{sum(f.category == 'performance' for f in findings)} findings")
        network = [o for o in reversed(self.service.store.observations) if o.kind in {"packet", "proxy"}][:500]
        populate(self.network_table, [(o.data.get("protocol", "CONNECT" if o.data.get("encrypted") else "HTTP"),
                                      f"{o.data.get('src_ip', 'local proxy')}:{o.data.get('src_port', '')}",
                                      f"{o.data.get('dst_ip', o.subject)}:{o.data.get('dst_port', '')}",
                                      o.data.get("dns_query") or o.data.get("http_host", ""), o.data.get("size_bytes", 0)) for o in network])

    def selected_finding(self):
        row = self.finding_table.currentRow()
        item = self.finding_table.item(row, 0) if row >= 0 else None
        return self.service.store.findings.get(item.data(Qt.ItemDataRole.UserRole + 1)) if item else None

    def show_finding(self):
        finding = self.selected_finding()
        if finding:
            details = (
                f"{finding.rule_id} · {finding.title}\n\n{finding.explanation}"
                f"\n\nNext step: {finding.recommendation}\n\nFirst: {finding.first_seen}"
                f"\nLast: {finding.last_seen}\n\nEvidence:\n"
                f"{json.dumps(finding.observation.data, indent=2)}"
            )
            context = finding.investigation
            if context:
                details += (
                    "\n\nInvestigation context"
                    f"\nTenant: {context.tenant_id or 'Personal / local'}"
                    f"\nProcess identity: {context.process_identity or 'Unavailable'}"
                    f"\nCorrelation window: {context.window_seconds}s"
                    f"\nAncestry: {' -> '.join(context.ancestry) or 'Unavailable'}"
                    "\nRelated evidence:"
                )
                details += "".join(
                    f"\n- {item.timestamp} | {item.source} | {item.kind} | "
                    f"{item.relationship} | {item.subject}"
                    + (f" | {json.dumps(item.summary, sort_keys=True)}" if item.summary else "")
                    for item in context.evidence
                )
            self.details.setPlainText(details)
        else:
            self.details.clear()

    def toggle_monitor(self):
        if self.monitor and self.monitor.isRunning():
            self.monitor.requestInterruption()
            self.start_button.setEnabled(False)
            self.report_status("Stopping collectors…")
            return
        self.demo = False
        if self.repository:
            try:
                self.session_id = self.repository.start_session(self.tenant_id, socket.gethostname())
            except (sqlite3.Error, ValueError) as error:
                self.report_status(f"Monitoring session could not be created: {error}")
                return
        self.binary_worker = BinaryWorker()
        self.binary_worker.observations.connect(self.ingest)
        self.binary_worker.status.connect(self.report_status)
        self.binary_worker.finished.connect(self.update_controls)
        self.binary_worker.start()
        self.monitor = MonitorWorker(replace(self.settings))
        self.monitor.observations.connect(self.ingest)
        self.monitor.processes.connect(self.receive_processes)
        self.monitor.connections.connect(self.receive_connections)
        self.monitor.status.connect(self.report_status)
        self.monitor.capture_state.connect(self.set_capture_state)
        self.monitor.proxy_state.connect(self.set_proxy_state)
        self.monitor.finished.connect(self.monitor_finished)
        self.monitor.start()
        self.report_status("Host monitoring started. CPU rates become available after the second sample.")
        self.update_controls()
        self.dirty = True

    def monitor_finished(self):
        if self.repository and self.session_id:
            try:
                self.repository.end_session(self.tenant_id, self.session_id, "error" if self.monitor.failed else "stopped")
            except sqlite3.Error as error:
                self.report_status(f"Monitoring session could not be finalized: {error}")
            finally:
                self.session_id = None
        if self.binary_worker:
            self.binary_worker.requestInterruption()
        self.update_controls()
        self.dirty = True

    def update_controls(self):
        active = bool(self.monitor and self.monitor.isRunning())
        waiting_binary = bool(not active and self.binary_worker and self.binary_worker.isRunning())
        self.start_button.setEnabled(not waiting_binary)
        self.start_button.setText("Stop monitoring" if active else "Start monitoring")
        self.settings_button.setEnabled(not active and not waiting_binary)
        self.tenant_selector.setEnabled(bool(self.repository) and not active and not waiting_binary and not (self.task and self.task.isRunning()))
        self.capture_button.setEnabled(active)
        self.proxy_button.setEnabled(active)
        busy = bool(self.task and self.task.isRunning())
        self.cancel_button.setEnabled(busy)
        self.ai_button.setEnabled(False)

    def set_capture_state(self, active):
        self.capture_active = active
        self.capture_button.setText("Stop packet capture" if active else "Start packet capture")

    def set_proxy_state(self, active):
        self.proxy_active = active
        self.proxy_button.setText("Stop proxy :8890" if active else "Start proxy :8890")
        self.exception_button.setEnabled(active)

    def add_selected_domain(self):
        from urllib.parse import urlsplit
        host = ""
        if self.tabs.currentWidget() is self.network_table:
            row = self.network_table.currentRow()
            item = self.network_table.item(row, 3) if row >= 0 else None
            host = item.text() if item else ""
        else:
            finding = self.selected_finding()
            if finding:
                host = finding.observation.data.get("http_host") or finding.observation.data.get("dns_query", "")
        if host and ":" in host:
            try:
                host = urlsplit("//" + host).hostname or ""
            except ValueError:
                host = ""
        domain, accepted = QInputDialog.getText(self, "Add trusted domain", "Domain or *.example.com (active tenant only):", text=host)
        if accepted:
            self.domain_panel.entry.setText(domain)
            self.domain_panel.add()

    def toggle_capture(self):
        self.monitor.commands.put("capture_stop" if self.capture_active else "capture_start")

    def toggle_proxy(self):
        self.monitor.commands.put("proxy_stop" if self.proxy_active else "proxy_start")

    def edit_settings(self):
        dialog = SettingsDialog(self.settings, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                settings = dialog.value()
                replacement = InspectionService(settings, self.repository, self.tenant_id)
                self.save_profile_settings(settings)
                replacement.store = self.service.store
                self.service, self.settings = replacement, settings
                self.domain_panel.reload(settings)
                self.report_status("Settings saved; new rules apply to incoming observations")
            except (ValueError, TypeError, OSError) as error:
                QMessageBox.warning(self, "Settings could not be saved", str(error))

    def run_task(self, function, on_result):
        if self.task and self.task.isRunning():
            self.report_status("A task is already running. Cancel it or wait for completion.")
            return
        self.task = TaskWorker(function)
        self.task.progress.connect(self.ingest)
        self.task.result.connect(on_result)
        self.task.error.connect(lambda message: self.inspection_output.setPlainText(message))
        self.task.error.connect(self.report_status)
        self.task.finished.connect(self.update_controls)
        self.task.start()
        self.update_controls()

    def cancel_task(self):
        if self.task:
            self.task.requestInterruption()
            self.report_status("Cancellation requested; waiting for the current file or local AI request to finish…")

    def choose_binary(self):
        filename, _ = QFileDialog.getOpenFileName(self, "Inspect a Windows binary", "", "Windows binaries (*.exe *.dll *.sys *.scr);;All files (*)")
        if filename:
            self.inspect_binary(filename)

    def inspect_binary(self, filename):
        self.tabs.setCurrentIndex(4)
        self.inspection_output.setPlainText(f"Inspecting {filename}…")
        def complete(observation):
            self.ingest([observation])
            self.inspection_output.setPlainText(json.dumps(observation.data, indent=2))
        self.run_task(lambda _: self.inspector.inspect(filename), complete)

    def inspect_process(self, row, _column):
        item = self.process_table.item(row, 4)
        if item and item.text() and not item.text().startswith("[Path unavailable"):
            self.inspect_binary(item.text())

    def choose_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder for bounded binary inspection")
        if not folder:
            return
        self.inspection_output.setPlainText(f"Scanning {folder}…")
        def scan(worker):
            stack = [Path(folder)]
            checked = errors = entries = 0
            examples = []
            while stack and checked < 200 and entries < 10000 and not worker.isInterruptionRequested():
                directory = stack.pop()
                try:
                    import os
                    with os.scandir(directory) as children:
                        for child in children:
                            entries += 1
                            if entries >= 10000 or checked >= 200 or worker.isInterruptionRequested(): break
                            if child.is_symlink() or (hasattr(Path(child.path), "is_junction") and Path(child.path).is_junction()): continue
                            if child.is_dir(follow_symlinks=False): stack.append(Path(child.path))
                            elif Path(child.name).suffix.lower() in {".exe", ".dll", ".sys", ".scr"}:
                                checked += 1
                                try:
                                    observation = self.inspector.inspect(child.path)
                                    worker.progress.emit([observation])
                                    if len(examples) < 30: examples.append(observation.data)
                                except (OSError, ValueError): errors += 1
                except OSError:
                    errors += 1
            return dict(files_attempted=checked, errors=errors, directory_entries=entries,
                        cancelled=worker.isInterruptionRequested(), bounded_scan=True, sample_results=examples)
        self.run_task(scan, lambda result: self.inspection_output.setPlainText(json.dumps(result, indent=2)))

    def choose_pcap(self):
        filename, _ = QFileDialog.getOpenFileName(self, "Import packet capture", "", "Packet captures (*.pcap *.pcapng);;All files (*)")
        if not filename: return
        self.inspection_output.setPlainText("Reading capture; maximum 100,000 packets…")
        def task(worker):
            batch = []
            def receive(observation):
                batch.append(observation)
                if len(batch) >= 200:
                    worker.progress.emit(list(batch))
                    batch.clear()
            count = read_pcap(filename, receive, worker.isInterruptionRequested)
            if batch: worker.progress.emit(batch)
            return f"Read {count} packets (100,000 maximum). Cancelled: {worker.isInterruptionRequested()}. Review the Findings and Packets tabs."
        self.run_task(task, self.inspection_output.setPlainText)

    def list_interfaces(self):
        self.run_task(lambda _: interfaces(), lambda result: self.inspection_output.setPlainText("Copy an interface ID into Settings:\n\n" + "\n\n".join(f"{label}\n{identifier}" for identifier, label in result)))

    def save_profile_settings(self, settings):
        if self.repository:
            self.repository.save_settings(self.tenant_id, settings)
        elif not self.demo:
            settings.save()

    def apply_domain_policy(self, domains, mode):
        try:
            settings = replace(self.settings, trusted_domains=domains, domain_exception_mode=mode).validate()
            self.save_profile_settings(settings)
            self.settings = settings
            self.service.settings = settings
            self.domain_panel.reload(settings)
            if self.monitor and self.monitor.isRunning():
                self.monitor.commands.put(("proxy_domains", {"domains": list(domains), "mode": mode}))
            self.report_status("Tenant domain exceptions saved; new rules and Windows bypass updates apply to new traffic")
        except (OSError, ValueError, sqlite3.Error) as error:
            self.domain_panel.reload(self.settings)
            QMessageBox.warning(self, "Exception could not be saved", str(error))

    def reload_tenants(self):
        self.tenant_selector.blockSignals(True)
        self.tenant_selector.clear()
        if self.repository:
            for tenant in self.repository.list():
                if tenant["status"] == "active":
                    self.tenant_selector.addItem(tenant["name"], tenant["id"])
            self.tenant_selector.setCurrentIndex(self.tenant_selector.findData(self.tenant_id))
        else:
            self.tenant_selector.addItem("Demo / session only")
        self.tenant_selector.blockSignals(False)

    def switch_tenant(self):
        tenant_id = self.tenant_selector.currentData()
        if not self.repository or tenant_id == self.tenant_id:
            return
        if any(worker and worker.isRunning() for worker in (self.monitor, self.binary_worker, self.task)):
            self.reload_tenants()
            self.report_status("Stop monitoring and finish tasks before switching tenants")
            return
        try:
            settings = self.repository.settings(tenant_id)
            service = InspectionService(settings, self.repository, tenant_id)
        except (OSError, ValueError, sqlite3.Error) as error:
            self.reload_tenants()
            self.report_status(f"Tenant could not be opened: {error}")
            return
        self.tenant_id, self.settings, self.service = tenant_id, settings, service
        self.tenant_panel.active_tenant = tenant_id
        self.latest_processes = []
        for widget in (self.process_table, self.connection_table, self.network_table):
            widget.setRowCount(0)
        self.inspection_output.clear()
        self.details.clear()
        self.activity.clear()
        self.inspector = BinaryInspector()
        self.domain_panel.reload(settings)
        self.dirty = True
        self.refresh()
        self.report_status(f"Active tenant: {self.repository.profile(tenant_id)['name']}. Monitoring observes this PC for this organization.")

    def tab_changed(self, _index):
        if self.tabs.currentWidget() is self.tenant_panel:
            self.tenant_panel.refresh()

    def export(self):
        filename, _ = QFileDialog.getSaveFileName(self, "Export findings report", "sentinel-report.json", "JSON (*.json)")
        if filename:
            try:
                self.service.store.export(filename)
                self.report_status(f"Report saved: {filename}")
            except OSError as error:
                QMessageBox.warning(self, "Export failed", str(error))

    def load_demo(self):
        rows = [Observation("process", "4242:1", dict(pid=4242, name="svchost.exe", path=r"C:\Users\Demo\AppData\Temp\svchost.exe", cpu_percent=38.2, cpu_ready=True, rss_mb=326.4, high_cpu_samples=4, system_name_wrong_path=True)),
                Observation("process", "6010:1", dict(pid=6010, name="browser.exe", path=r"C:\Program Files\Browser\browser.exe", cpu_percent=7.8, cpu_ready=True, rss_mb=2280.1, high_cpu_samples=0))]
        self.receive_processes(rows)
        self.ingest(rows + [Observation("packet", "192.0.2.10:50100 → 198.51.100.20:80/TCP", dict(src_ip="192.0.2.10", src_port=50100, dst_ip="198.51.100.20", dst_port=80, protocol="TCP", size_bytes=420, cleartext_auth=True, http_host="demo.example"))])
        self.refresh()
        self.finding_table.selectRow(0)

    def closeEvent(self, event):
        running = False
        for worker in (self.monitor, self.binary_worker, self.task):
            if worker and worker.isRunning():
                worker.requestInterruption()
                running = True
        if running:
            event.ignore()
            self.report_status("Stopping workers before closing…")
            if not self.closing:
                self.closing = True
                self.shutdown_timer = QTimer(self)
                self.shutdown_timer.timeout.connect(self.finish_close)
                self.shutdown_timer.start(200)
        else:
            event.accept()

    def finish_close(self):
        if all(not worker or not worker.isRunning() for worker in (self.monitor, self.binary_worker, self.task)):
            self.shutdown_timer.stop()
            self.close()
