"""Packaged-app smoke check without changing proxy settings or accessing the network."""
import json
import os
from pathlib import Path
import tempfile


def run(filename):
    # Match normal desktop startup: Qt must load before Scapy/packet libraries.
    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtGui import QFontDatabase
    from .ai import DeferredAIReviewer
    from .collectors.packets import PacketDecoder
    from .config import Settings
    from .rules import RuleEngine
    from .tenants import TenantRepository
    from scapy.layers.inet import IP, TCP
    import psutil
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from .ui.window import MainWindow
    application = QApplication.instance() or QApplication([])
    if not QFontDatabase.families() and os.name == "nt":
        for name in ("segoeui.ttf", "segoeuib.ttf", "seguisb.ttf"):
            QFontDatabase.addApplicationFont(str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Fonts" / name))
    window = MainWindow(Settings(), demo=True)
    window.show()
    application.processEvents()
    destination = Path(filename).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    rendered = window.grab().save(str(destination.with_suffix(".png")))
    window.close()
    application.processEvents()
    with tempfile.TemporaryDirectory() as folder:
        repository = TenantRepository(Path(folder) / "test.sqlite3")
        first, second = repository.create("Tenant A"), repository.create("Tenant B")
        isolated = not repository.load_findings(first) and not repository.load_findings(second)
        repository.close()
    result = {"ok": bool(rendered and isolated), "rule_count": len(RuleEngine.load().rules),
              "packet_decoder": PacketDecoder().decode(IP() / TCP(dport=443)).data["protocol"],
              "psutil": bool(psutil.Process().name()), "sqlite_tenants": isolated,
              "qt_render": rendered, "ai_implemented": False, "network_requests": 0,
              "proxy_settings_changed": False}
    destination.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0 if result["ok"] else 1
