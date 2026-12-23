"""From fake SSH servers to the client report: scan, export, report, without network."""
import json
from pathlib import Path

import pytest

from cbom.cli import main
from cbom.core.store import ObservationStore
from cbom.net.sshwire import split_identification, split_packet
from cbom.report.model import build_report
from helpers.fakes import FakeResolver
from helpers.servers import free_port
from helpers.sshserver import Script, serve_ssh
from helpers.sysresolver import SystemResolver

DATA = Path(__file__).parent / "data" / "ssh"


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver({}))
    SystemResolver(monkeypatch, {})  # only localhost resolves: never leave 127.0.0.1


def _scripts(name: str, key_types: tuple[str, ...]) -> list[Script]:
    folder = DATA / name
    return [Script((folder / "hello.bin").read_bytes())] + [
        Script((folder / f"hostkey-{t}.bin").read_bytes()) for t in key_types]


def _client_messages(sent: bytes) -> tuple[str, list[int]]:
    banner, rest = split_identification(sent)
    types = []
    while rest:
        mtype, _, rest = split_packet(rest)
        types.append(mtype)
    return banner.raw, types


def test_scan_export_report_ssh(tmp_path, offline, capsys):
    closed = free_port()
    modern = _scripts("modern", ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"))
    weak = _scripts("weak", ("ssh-rsa", "ssh-dss"))
    targets, db = tmp_path / "targets.txt", tmp_path / "m.sqlite"
    cbom, html = tmp_path / "cbom.json", tmp_path / "rapport.html"
    with serve_ssh(modern) as good, serve_ssh(weak) as bad:
        targets.write_text(f"scope localhost\nssh localhost:{good.port}\nssh localhost:{bad.port}\n"
                           f"ssh localhost:{closed}\n")
        assert main(["scan", str(targets), "--db", str(db), "--output", str(cbom), "--interval", "0"]) == 0
    err = capsys.readouterr().err
    for port in (good.port, bad.port, closed):
        assert f"ssh://localhost:{port}" in err

    components = json.loads(cbom.read_text())["components"]
    ssh = [c for c in components if c.get("cryptoProperties", {}).get("protocolProperties", {}).get("type") == "ssh"]
    assert len(ssh) == 2

    exported = tmp_path / "again.json"
    assert main(["export", "--db", str(db), "--output", str(exported)]) == 0
    assert exported.read_bytes() == cbom.read_bytes()

    assert main(["report", "--db", str(db), "--output", str(html)]) == 0
    capsys.readouterr()
    store = ObservationStore.open_read_only(db)
    run = store.latest_run()
    report = build_report(store.observations(run.run_id), run, store.run_state(run.run_id))
    store.close()
    text = html.read_text()
    for rule in ("ssh-kex-weak", "ssh-dss", "rsa-short"):
        assert f'id="constat-{rule}"' in text
    assert report.pqc.hybrid == (f"ssh://localhost:{good.port}",)
    assert f"ssh://localhost:{bad.port}" in report.pqc.none
    assert report.pqc.unknown == (f"ssh://localhost:{closed}",)
    assert (f"ssh://localhost:{closed}", "Service SSH") in {(g.target, g.control) for g in report.gaps}
    assert 'id="non-verifie"' in text and "Service SSH" in text
    assert "Pour chaque serveur SSH déclaré" in text

    for server, count in ((good, 4), (bad, 3)):
        assert len(server.received) == count
        for sent in server.received:
            first, types = _client_messages(sent)
            assert first == "SSH-2.0-cbom"
            assert set(types) <= {1, 20, 30} and all(t < 50 for t in types)
            assert 5 not in types and 21 not in types
