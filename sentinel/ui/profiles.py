"""Tenant management and trusted-domain UI adapters."""
import json
from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget, QAbstractItemView, QHeaderView,
)
from ..config import data_directory
from ..domains import normalize_domain


class TenantDialog(QDialog):
    def __init__(self, parent, profile=None):
        super().__init__(parent)
        self.setWindowTitle("Tenant details" if profile else "Create tenant")
        self.resize(520, 360)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        profile = profile or {}
        self.name = QLineEdit(profile.get("name", ""))
        self.name.setReadOnly(bool(profile))
        self.name.setMaxLength(120)
        self.contact = QLineEdit(profile.get("contact", ""))
        self.contact.setMaxLength(500)
        self.notes = QPlainTextEdit(profile.get("notes", ""))
        self.status = QComboBox()
        self.status.addItems(["active", "archived"])
        self.status.setCurrentText(profile.get("status", "active"))
        for label, widget in [("Name", self.name), ("Contact", self.contact), ("Notes", self.notes)]:
            form.addRow(label, widget)
        if profile:
            form.addRow("Status", self.status)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class TenantPanel(QWidget):
    changed = pyqtSignal()

    def __init__(self, repository, active_tenant, parent=None):
        super().__init__(parent)
        self.repository, self.active_tenant = repository, active_tenant
        layout = QVBoxLayout(self)
        note = QLabel("Local organization profiles. Monitoring observes this PC for the selected tenant. Profiles share this Windows account; remote logins and synchronization are deferred.")
        note.setWordWrap(True)
        layout.addWidget(note)
        controls = QHBoxLayout()
        for title, action in [("Create tenant…", self.create), ("Edit selected…", self.edit), ("View sessions", self.history)]:
            button = QPushButton(title)
            button.clicked.connect(action)
            button.setEnabled(repository is not None)
            controls.addWidget(button)
        controls.addStretch()
        layout.addLayout(controls)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Organization", "Contact", "Status", "Findings", "Sessions", "Last monitored", "Tenant ID"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output)
        layout.addWidget(QLabel(f"Local database: {data_directory() / 'tenants.sqlite3'}"))
        self.rows = []
        self.refresh()

    def refresh(self):
        if not self.repository:
            self.output.setPlainText("Demo/session-only mode: tenant changes are unavailable.")
            return
        self.rows = self.repository.list()
        self.table.setRowCount(len(self.rows))
        for index, row in enumerate(self.rows):
            for column, key in enumerate(("name", "contact", "status", "findings", "sessions", "last_seen", "id")):
                self.table.setItem(index, column, QTableWidgetItem(str(row[key] or "—")))

    def selected(self):
        index = self.table.currentRow()
        return self.rows[index] if 0 <= index < len(self.rows) else None

    def create(self):
        dialog = TenantDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                self.repository.create(dialog.name.text(), dialog.contact.text(), dialog.notes.toPlainText())
                self.refresh()
                self.changed.emit()
            except ValueError as error:
                QMessageBox.warning(self, "Tenant could not be created", str(error))

    def edit(self):
        row = self.selected()
        if not row:
            return
        dialog = TenantDialog(self, row)
        if row["id"] == self.active_tenant:
            dialog.status.setEnabled(False)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                self.repository.update(row["id"], dialog.contact.text(), dialog.notes.toPlainText(), dialog.status.currentText())
                self.refresh()
                self.changed.emit()
            except ValueError as error:
                QMessageBox.warning(self, "Tenant could not be updated", str(error))

    def history(self):
        row = self.selected()
        if row:
            self.output.setPlainText(json.dumps({"tenant": row, "sessions": self.repository.session_history(row["id"])}, indent=2))


class DomainPanel(QWidget):
    policy_changed = pyqtSignal(list, str)

    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.settings = settings
        layout = QVBoxLayout(self)
        note = QLabel("Trusted domains belong to the active tenant. Exact names and *.example.com are supported. Windows bypass affects applications using the system proxy; passive capture can still observe their traffic.")
        note.setWordWrap(True)
        layout.addWidget(note)
        row = QHBoxLayout()
        self.entry = QLineEdit()
        self.entry.setPlaceholderText("example.com or *.example.com")
        row.addWidget(self.entry, 1)
        add = QPushButton("Add to exception")
        add.clicked.connect(self.add)
        row.addWidget(add)
        remove = QPushButton("Remove selected")
        remove.clicked.connect(self.remove)
        row.addWidget(remove)
        layout.addLayout(row)
        self.mode = QComboBox()
        self.mode.addItem("Bypass Windows proxy for trusted domains", "bypass")
        self.mode.addItem("Keep proxying; suppress matching domain alerts", "suppress")
        self.mode.setCurrentIndex(0 if settings.domain_exception_mode == "bypass" else 1)
        self.mode.currentIndexChanged.connect(self.change_mode)
        layout.addWidget(self.mode)
        self.table = QTableWidget(0, 1)
        self.table.setHorizontalHeaderLabels(["Trusted domain"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)
        self.reload(settings)

    def reload(self, settings):
        self.settings = settings
        self.mode.blockSignals(True)
        self.mode.setCurrentIndex(0 if settings.domain_exception_mode == "bypass" else 1)
        self.mode.blockSignals(False)
        self.table.setRowCount(len(settings.trusted_domains))
        for row, domain in enumerate(settings.trusted_domains):
            self.table.setItem(row, 0, QTableWidgetItem(domain))

    def add(self):
        try:
            domain = normalize_domain(self.entry.text())
            self.policy_changed.emit(list(dict.fromkeys(self.settings.trusted_domains + [domain])), self.mode.currentData())
            self.entry.clear()
        except ValueError as error:
            QMessageBox.information(self, "Enter a domain", str(error))

    def remove(self):
        row = self.table.currentRow()
        if row >= 0:
            domain = self.table.item(row, 0).text()
            self.policy_changed.emit([p for p in self.settings.trusted_domains if p != domain], self.mode.currentData())

    def change_mode(self):
        self.policy_changed.emit(list(self.settings.trusted_domains), self.mode.currentData())
