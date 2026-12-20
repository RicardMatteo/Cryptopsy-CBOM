import json

import pytest

from cbom.cli import build_collectors, main
from cbom.core.collector import kinds_of
from cbom.core.pacing import ScanSettings
from cbom.core.store import ObservationStore
from cbom.export.validate import validate_cbom
from cbom.net.crtsh import CtResult
from helpers.certs import make_leaf_pem
from helpers.fakes import FakeResolver, ok
from helpers.servers import free_port, serve


@pytest.fixture(autouse=True)
def offline_dns(monkeypatch):
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver({}))
    def no_fetch(domain, timeout_s):
        raise AssertionError("MTA-STS policy fetched")
    monkeypatch.setattr("cbom.cli.fetch_mta_sts_policy", no_fetch)


def test_scan_registers_layer_1_1_collectors():
    collectors = build_collectors(ScanSettings(), ("example.com",))
    assert [c.name for c in collectors] == [
        "tls.sslyze", "dns.mailpolicy", "dns.dnssec", "dns.dkim", "dns.dane", "mail.mtasts"]
    assert kinds_of(collectors) == {"tls": True, "smtp": True, "imap": True, "dns": False}


@pytest.fixture(scope="module")
def leaf(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"))


def scan(tmp_path, targets_text):
    targets = tmp_path / "targets.txt"
    targets.write_text(targets_text)
    return main(["scan", str(targets), "--db", str(tmp_path / "m.sqlite"),
                 "--output", str(tmp_path / "cbom.json"), "--interval", "0"])


def test_scan_contacts_only_listed_targets(tmp_path, leaf):
    with serve(*leaf) as listed, serve(*leaf) as unlisted:
        assert scan(tmp_path, f"scope localhost\ntls localhost:{listed.port}\n"
                              f"# tls localhost:{unlisted.port}\n") == 0
    assert listed.connections > 0 and unlisted.connections == 0
    text = (tmp_path / "cbom.json").read_text()
    validate_cbom(text)
    assert any(c["cryptoProperties"]["assetType"] == "certificate" for c in json.loads(text)["components"])


def test_scan_refuses_out_of_scope_file_before_any_connection(tmp_path, leaf, capsys):
    with serve(*leaf) as srv:
        rc = scan(tmp_path, f"scope localhost\ntls localhost:{srv.port}\ntls example.org:443\n")
    assert rc == 2 and srv.connections == 0
    assert "targets.txt: line 3: out of scope" in capsys.readouterr().err
    assert ObservationStore(tmp_path / "m.sqlite").runs() == []


def test_scan_refuses_malformed_line(tmp_path, capsys):
    assert scan(tmp_path, "scope localhost\ntls localhost\n") == 2
    assert "targets.txt: line 2:" in capsys.readouterr().err
    assert not (tmp_path / "m.sqlite").exists()


def test_scan_without_approved_targets_fails(tmp_path, capsys):
    assert scan(tmp_path, "scope localhost\n# tls localhost:443\n") == 2
    assert "no approved targets" in capsys.readouterr().err


def test_scan_closed_port_is_undetermined_not_failure(tmp_path, capsys):
    assert scan(tmp_path, f"scope localhost\ntls localhost:{free_port()}\n") == 0
    components = json.loads((tmp_path / "cbom.json").read_text())["components"]
    assert any({"name": "cbom:status", "value": "undetermined"} in c.get("properties", [])
               for c in components)
    assert "2 observations (1 undetermined) -> " in capsys.readouterr().out
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "e.json")]) == 0
    assert "2 observations (1 undetermined) -> " in capsys.readouterr().out


def test_scan_summary_counts_only_undetermined_observations(tmp_path, leaf, capsys):
    with serve(*leaf) as srv:
        assert scan(tmp_path, f"scope localhost\ntls localhost:{srv.port}\n"
                              f"tls localhost:{free_port()}\n") == 0
    out = capsys.readouterr().out
    count, rest = out.split(" observations (")
    assert int(count) > 1 and rest.startswith("1 undetermined) -> ")


def test_export_regenerates_without_scanning(tmp_path, leaf, monkeypatch):
    with serve(*leaf) as srv:
        assert scan(tmp_path, f"scope localhost\ntls localhost:{srv.port}\n") == 0

    def no_network(*args, **kwargs):
        raise AssertionError("network used during export")
    monkeypatch.setattr("cbom.collectors.tls.Scanner", no_network)
    again = tmp_path / "again.json"
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(again)]) == 0
    first = json.loads((tmp_path / "cbom.json").read_text())["components"]
    assert json.loads(again.read_text())["components"] == first


def test_export_missing_database_creates_nothing(tmp_path, capsys):
    db = tmp_path / "missing.sqlite"
    assert main(["export", "--db", str(db), "--output", str(tmp_path / "c.json")]) == 1
    assert f"no such database: {db}" in capsys.readouterr().err
    assert not db.exists()


def test_export_without_runs_fails(tmp_path, capsys):
    ObservationStore(tmp_path / "m.sqlite").close()
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "c.json")]) == 1
    assert "no scan run" in capsys.readouterr().err


def test_export_unknown_run_fails(tmp_path, leaf, capsys):
    with serve(*leaf) as srv:
        assert scan(tmp_path, f"scope localhost\ntls localhost:{srv.port}\n") == 0
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "c.json"),
                 "--run", "nope"]) == 1
    assert "unknown run" in capsys.readouterr().err


def test_discover_writes_file_and_never_overwrites_an_edited_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("cbom.cli.fetch_ct_names",
                        lambda domain, **kw: CtResult(frozenset({"www.example.com"}), "crt.sh unavailable: HTTP 429"))
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver(
        {("example.com", "A"): ok("192.0.2.10"), ("www.example.com", "A"): ok("192.0.2.10")}))
    out = tmp_path / "targets.txt"
    assert main(["discover", "example.com", "--output", str(out)]) == 0
    assert "tls www.example.com:443" in out.read_text()
    assert "crt.sh unavailable: HTTP 429" in capsys.readouterr().err
    out.write_text("edited")
    assert main(["discover", "example.com", "--output", str(out)]) == 1
    assert out.read_text() == "edited"
    assert main(["discover", "example.com", "--output", str(out), "--force"]) == 0
    assert "scope example.com" in out.read_text()


@pytest.mark.parametrize("domain", ["", "  ", "bad domain", "a..b"])
def test_discover_rejects_invalid_domain(tmp_path, domain, capsys):
    out = tmp_path / "targets.txt"
    assert main(["discover", domain, "--output", str(out)]) == 2
    assert "invalid domain" in capsys.readouterr().err
    assert not out.exists()


def test_missing_output_directory_fails_before_any_work(tmp_path, leaf, capsys):
    missing = tmp_path / "nope" / "out"
    targets = tmp_path / "targets.txt"
    targets.write_text("scope localhost\ntls localhost:1\n")
    with serve(*leaf) as srv:
        targets.write_text(f"scope localhost\ntls localhost:{srv.port}\n")
        assert main(["scan", str(targets), "--db", str(tmp_path / "m.sqlite"),
                     "--output", str(missing), "--interval", "0"]) == 2
        assert srv.connections == 0
    assert not (tmp_path / "m.sqlite").exists()
    assert "output directory" in capsys.readouterr().err
    assert main(["discover", "example.com", "--output", str(missing)]) == 2
    assert "output directory" in capsys.readouterr().err
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(missing)]) == 2
    assert "output directory" in capsys.readouterr().err
    assert not (tmp_path / "m.sqlite").exists()


def test_scan_reports_progress_per_target_on_stderr(tmp_path, leaf, capsys):
    closed = free_port()
    with serve(*leaf) as srv:
        assert scan(tmp_path, f"scope localhost\ntls localhost:{srv.port}\n"
                              f"tls localhost:{closed}\n") == 0
    captured = capsys.readouterr()
    lines = captured.err.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("[1/2] ") and lines[0].endswith(f":{srv.port} ok")
    assert lines[1].endswith(" 1 undetermined") and lines[1].startswith("[2/2] ")
    assert "[" not in captured.out


def test_scan_without_scope_line_reports_no_line_number(tmp_path, capsys):
    assert scan(tmp_path, "tls localhost:443\n") == 2
    assert capsys.readouterr().err.strip() == "targets.txt: no scope line"
