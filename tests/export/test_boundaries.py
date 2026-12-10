from pathlib import Path

import cbom


def test_core_and_export_never_import_collectors():
    root = Path(cbom.__file__).parent
    for package in ("core", "export"):
        for source in (root / package).glob("*.py"):
            text = source.read_text()
            assert "cbom.collectors" not in text and "sslyze" not in text, source
