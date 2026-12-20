from pathlib import Path

import cbom

FORBIDDEN = ("cbom.collectors", "cbom.net", "cbom.discover", "cbom.cli", "sslyze")


def test_core_export_and_report_never_import_collectors_net_discover_or_cli():
    root = Path(cbom.__file__).parent
    sources = [s for package in ("core", "export", "report") for s in (root / package).rglob("*.py")]
    assert sources
    for source in sources:
        text = source.read_text()
        for name in FORBIDDEN:
            assert name not in text, f"{source} references {name}"
