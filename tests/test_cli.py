import json

import pytest

from cbom.cli import build_collectors, main
from cbom.core.collector import kinds_of
from cbom.core.pacing import ScanSettings
from cbom.core.scope import Target
from cbom.core.store import ObservationStore
from cbom.export.validate import validate_cbom
from cbom.net.crtsh import CtResult
from helpers.certs import make_leaf_pem
from helpers.factories import T0, make_observation
from helpers.fakes import FakeResolver, ok
from helpers.olddb import OLD_RUN, make_old_database
from helpers import servers
from helpers.servers import free_port, serve
from helpers.sysresolver import SystemResolver


@pytest.fixture(autouse=True)
def offline_dns(monkeypatch):
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver({}))
    def no_fetch(domain, timeout_s):
        raise AssertionError("MTA-STS policy fetched")
    monkeypatch.setattr("cbom.cli.fetch_mta_sts_policy", no_fetch)


def test_scan_registers_layer_1_1_collectors():
    collectors = build_collectors(ScanSettings(), ("example.com",))
    assert [c.name for c in collectors] == [
        "tls.sslyze", "dns.mailpolicy", "dns.dnssec", "dns.dkim", "dns.dane", "mail.mtasts", "ssh"]
    assert kinds_of(collectors) == {"tls": True, "smtp": True, "imap": True, "dns": False, "ssh": True}


@pytest.fixture(scope="module")
def leaf(tmp_path_factory):
    return make_leaf_pem(tmp_path_factory.mktemp("pki"))


def scan(tmp_path, targets_text, *options):
    targets = tmp_path / "targets.txt"
    targets.write_text(targets_text)
    return main(["scan", str(targets), "--db", str(tmp_path / "m.sqlite"),
                 "--output", str(tmp_path / "cbom.json"), "--interval", "0", *options])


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
        {("example.com", "A"): ok("8.8.4.10"), ("www.example.com", "A"): ok("8.8.4.10")}))
    out = tmp_path / "targets.txt"
    assert main(["discover", "example.com", "--output", str(out)]) == 0
    assert "tls www.example.com:443" in out.read_text()
    assert "crt.sh unavailable: HTTP 429" in capsys.readouterr().err
    out.write_text("edited")
    assert main(["discover", "example.com", "--output", str(out)]) == 1
    assert out.read_text() == "edited"
    assert main(["discover", "example.com", "--output", str(out), "--force"]) == 0
    assert "scope example.com" in out.read_text()


@pytest.mark.parametrize("domain", ["com", "gouv.fr", "GitHub.io."])
def test_discover_refuses_a_public_suffix_before_any_lookup(tmp_path, domain, capsys, monkeypatch):
    def forbidden(domain, **kw):
        raise AssertionError("crt.sh queried")
    monkeypatch.setattr("cbom.cli.fetch_ct_names", forbidden)
    out = tmp_path / "targets.txt"
    assert main(["discover", "example.com", domain, "--output", str(out)]) == 2
    assert "public suffix" in capsys.readouterr().err and not out.exists()


def test_scan_refuses_a_public_suffix_scope(tmp_path, capsys):
    assert scan(tmp_path, "scope com\ntls example.com:443\n") == 2
    assert "targets.txt: line 1: scope 'com' is a public suffix" in capsys.readouterr().err
    assert not (tmp_path / "m.sqlite").exists()


def test_names_of_the_local_network_are_scanned_only_on_request(tmp_path, leaf, monkeypatch):
    SystemResolver(monkeypatch, {"intranet.example.com.": ["127.0.0.1"]})
    with serve(*leaf) as srv:
        text = f"scope example.com\ntls intranet.example.com:{srv.port}\n"
        assert scan(tmp_path, text) == 0
        assert srv.connections == 0
        assert "non-public address refused" in (tmp_path / "cbom.json").read_text()
        assert scan(tmp_path, text, "--allow-private") == 0
        assert srv.connections > 0


def test_files_of_a_scan_are_for_their_owner_only(tmp_path):
    assert scan(tmp_path, f"scope localhost\ntls localhost:{free_port()}\n") == 0
    assert main(["report", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "r.html")]) == 0
    for name in ("m.sqlite", "cbom.json", "r.html"):
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o600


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


THREE = "scope localhost\ntls localhost:1\ntls localhost:2\ntls localhost:3\n"


@pytest.fixture
def interrupted(tmp_path, monkeypatch):
    """Scan three targets; Ctrl-C arrives halfway through the second."""
    class Collector:
        name, kinds = "fake", {"tls": True}
        def collect(self, target, ctx):
            yield make_observation(key=f"protocol:{target.uri}", target=target.uri,
                                   attributes={"version": "TLSv1.2", "endpoint": f"localhost:{target.port}"})
            if target.port == 2:
                raise KeyboardInterrupt
    monkeypatch.setattr("cbom.cli.build_collectors", lambda settings, scope=(): [Collector()])
    return lambda: scan(tmp_path, THREE)


def run_status(path):
    return [p["value"] for p in json.loads(path.read_text())["metadata"]["properties"]
            if p["name"] == "cbom:run_status"]


def test_interrupted_scan_exits_130_and_writes_an_explicitly_incomplete_cbom(tmp_path, interrupted, capsys):
    assert interrupted() == 130
    captured = capsys.readouterr()
    assert captured.err.splitlines() == ["[1/3] tls://localhost:1 ok", "scan interrupted: 1/3 targets completed"]
    assert captured.out == f"2 observations (0 undetermined), 2 targets not completed -> {tmp_path / 'cbom.json'}\n"
    text = (tmp_path / "cbom.json").read_text()
    validate_cbom(text)
    assert run_status(tmp_path / "cbom.json") == ["incomplete"]
    assert {c["bom-ref"] for c in json.loads(text)["components"]} == {
        "protocol:tls://localhost:1", "protocol:tls://localhost:2",
        "not-scanned:tls://localhost:2", "not-scanned:tls://localhost:3"}


def test_export_of_an_incomplete_run_warns_and_is_byte_identical(tmp_path, interrupted, capsys):
    interrupted()
    capsys.readouterr()
    again = tmp_path / "again.json"
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(again)]) == 0
    captured = capsys.readouterr()
    (warning,) = captured.err.splitlines()
    assert warning.startswith("warning: run ") and warning.endswith(" is incomplete: 1/3 targets completed")
    assert "2 observations (0 undetermined), 2 targets not completed -> " in captured.out
    assert again.read_bytes() == (tmp_path / "cbom.json").read_bytes()


def test_interrupt_while_the_cbom_is_written_still_writes_it(tmp_path, leaf, monkeypatch, capsys):
    import cbom.cli as cli
    real, calls = cli.to_json, []
    def once_interrupted(bom):
        calls.append(bom)
        if len(calls) == 1:
            raise KeyboardInterrupt
        return real(bom)
    monkeypatch.setattr("cbom.cli.to_json", once_interrupted)
    assert scan(tmp_path, f"scope localhost\ntls localhost:{free_port()}\n") == 130
    assert "scan interrupted: 1/1 targets completed" in capsys.readouterr().err
    assert run_status(tmp_path / "cbom.json") == ["complete"]


def test_complete_scan_is_marked_complete_and_exports_without_warning(tmp_path, capsys):
    assert scan(tmp_path, f"scope localhost\ntls localhost:{free_port()}\n") == 0
    assert run_status(tmp_path / "cbom.json") == ["complete"]
    capsys.readouterr()
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "e.json")]) == 0
    assert capsys.readouterr().err == ""
    assert (tmp_path / "e.json").read_bytes() == (tmp_path / "cbom.json").read_bytes()


def test_export_of_an_old_database_is_unknown_and_warns(tmp_path, capsys):
    db, out = tmp_path / "old.sqlite", tmp_path / "e.json"
    make_old_database(db)
    before = db.read_bytes()
    db.chmod(0o444)
    assert main(["export", "--db", str(db), "--output", str(out)]) == 0
    assert capsys.readouterr().err == (
        f"warning: run {OLD_RUN} has no completion record: targets may be missing\n")
    assert run_status(out) == ["unknown"]
    assert len(json.loads(out.read_text())["components"]) == 1
    assert db.read_bytes() == before


def test_partial_gaps_show_in_the_progress_line_and_the_summary(tmp_path, capsys, monkeypatch):
    from helpers.fakes import FakeResolver, ok
    table = {("_mta-sts.example.com", "TXT"): ok("v=STSv1; id=1")}  # policy host not approved
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", lambda **kw: FakeResolver(table))
    assert scan(tmp_path, "scope example.com\ndns example.com\n") == 0
    captured = capsys.readouterr()
    assert captured.err == "[1/1] dns://example.com 1 undetermined, 1 partial\n"
    assert " (1 undetermined, 1 partial) -> " in captured.out
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "e.json")]) == 0
    assert " (1 undetermined, 1 partial) -> " in capsys.readouterr().out


def test_runs_lists_the_latest_first_with_what_each_completed(tmp_path, interrupted, capsys):
    db = tmp_path / "m.sqlite"
    make_old_database(db)
    interrupted()
    interrupted()
    capsys.readouterr()
    store = ObservationStore(db)
    known = [r.run_id for r in store.runs()]
    store.close()
    before = db.read_bytes()
    assert main(["runs", "--db", str(db)]) == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert captured.err == "" and [line.split()[0] for line in lines] == known[::-1]
    by_run = {line.split()[0]: line for line in lines}
    assert by_run[OLD_RUN].endswith("unknown     targets not recorded")
    assert sum(line.endswith("incomplete  1/3 targets completed") for line in lines) == 2
    assert db.read_bytes() == before


def test_runs_without_any_run_or_database_fails(tmp_path, capsys):
    assert main(["runs", "--db", str(tmp_path / "no.sqlite")]) == 1
    assert one_error_line(capsys).startswith("no such database")
    ObservationStore(tmp_path / "m.sqlite").close()
    assert main(["runs", "--db", str(tmp_path / "m.sqlite")]) == 1
    assert one_error_line(capsys).startswith("no scan run in")
    assert not (tmp_path / "no.sqlite").exists()


@pytest.mark.parametrize("addresses, overlap", [
    (("127.0.0.1", "127.0.0.2"), True), (("127.0.0.1", "127.0.0.1"), False)])
def test_jobs_scan_two_servers_at_once_but_one_address_at_a_time(tmp_path, leaf, monkeypatch, addresses, overlap):
    order = []
    for name in "ab":
        monkeypatch.setitem(servers.PREAMBLES, name, lambda sock, name=name: order.append(name) or True)
    SystemResolver(monkeypatch, {f"{n}.example.com.": [address] for n, address in zip("ab", addresses)})
    with serve(*leaf, mode="a", address=addresses[0]) as a, serve(*leaf, mode="b", address=addresses[1]) as b:
        assert scan(tmp_path, f"scope example.com\ntls a.example.com:{a.port}\ntls b.example.com:{b.port}\n",
                    "--allow-private", "--jobs", "2") == 0
    assert set(order) == {"a", "b"}
    changes = sum(x != y for x, y in zip(order, order[1:]))
    assert changes > 1 if overlap else changes == 1
    versions = [c for c in json.loads((tmp_path / "cbom.json").read_text())["components"]
                if c["name"].startswith("TLSv1.2 ")]
    assert len(versions) == 2


def resume(tmp_path, *options):
    return main(["resume", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "cbom.json"),
                 "--interval", "0", *options])


def test_resume_scans_what_is_missing_in_the_same_run(tmp_path, interrupted, capsys, monkeypatch):
    assert interrupted() == 130
    run_id = ObservationStore(tmp_path / "m.sqlite").latest_run().run_id
    capsys.readouterr()
    calls = []
    class Collector:
        name, kinds = "fake", {"tls": True}
        def collect(self, target, ctx):
            calls.append(target.port)
            for approved in (1, 2, 3):  # a check may depend on a target that was completed before
                ctx.guard.check(Target("tls", "localhost", approved))
            yield make_observation(key=f"again:{target.uri}", target=target.uri, attributes={
                "version": "TLSv1.3", "endpoint": f"localhost:{target.port}"})
    monkeypatch.setattr("cbom.cli.build_collectors", lambda settings, scope=(): [Collector()])
    assert resume(tmp_path) == 0
    captured = capsys.readouterr()
    assert calls == [2, 3]
    assert captured.err.splitlines() == [
        f"resuming run {run_id}: 1/3 targets completed", "[1/2] tls://localhost:2 ok", "[2/2] tls://localhost:3 ok"]
    assert captured.out.startswith("3 observations (0 undetermined) -> ")
    doc = json.loads((tmp_path / "cbom.json").read_text())
    assert run_status(tmp_path / "cbom.json") == ["complete"]
    assert {"name": "cbom:run_id", "value": run_id} in doc["metadata"]["properties"]
    # The half-finished attempt on the second target no longer counts.
    assert {c["bom-ref"] for c in doc["components"]} == {
        "protocol:tls://localhost:1", "again:tls://localhost:2", "again:tls://localhost:3"}
    assert resume(tmp_path) == 1
    assert one_error_line(capsys) == f"run {run_id} cannot be resumed: it is complete"


def test_resume_can_be_interrupted_and_resumed_again(tmp_path, interrupted, capsys):
    assert interrupted() == 130
    assert resume(tmp_path) == 130
    assert "scan interrupted: 1/3 targets completed" in capsys.readouterr().err
    refs = [c["bom-ref"] for c in json.loads((tmp_path / "cbom.json").read_text())["components"]]
    assert sorted(refs) == ["not-scanned:tls://localhost:2", "not-scanned:tls://localhost:3",
                            "protocol:tls://localhost:1", "protocol:tls://localhost:2"]


def stored_run(tmp_path, text, planned, completed=()):
    store = ObservationStore(tmp_path / "m.sqlite")
    run = store.start_run(text, T0, planned)
    for target in completed:
        store.complete_target(run.run_id, target, T0)
    store.close()
    return run.run_id


def test_resume_closes_a_run_stopped_just_before_its_end(tmp_path):
    uri = "tls://localhost:1"
    stored_run(tmp_path, "scope localhost\ntls localhost:1\n", [uri], [uri])
    assert resume(tmp_path) == 0
    assert run_status(tmp_path / "cbom.json") == ["complete"]


def test_run_that_cannot_be_resumed_changes_nothing(tmp_path, capsys):
    db, out = tmp_path / "m.sqlite", tmp_path / "cbom.json"
    out.write_text("previous")
    assert resume(tmp_path) == 1
    assert one_error_line(capsys).startswith("no such database") and not db.exists()
    make_old_database(db)
    assert resume(tmp_path) == 1
    assert one_error_line(capsys).endswith("cannot be resumed: its planned targets were not recorded")
    assert resume(tmp_path, "--run", "nope") == 1
    assert one_error_line(capsys).startswith("unknown run nope")
    stored_run(tmp_path, "scope com\ntls example.com:443\n", ["tls://example.com:443"])
    assert resume(tmp_path) == 2
    assert "cannot be resumed: line 1: scope 'com' is a public suffix" in one_error_line(capsys)
    running = ObservationStore(db)
    running.lock_for_scan(resume=False)
    assert resume(tmp_path) == 1
    assert one_error_line(capsys) == f"error: database {db}: another scan is using it"
    running.close()
    assert out.read_text() == "previous"


@pytest.mark.parametrize("name, options, is_csv", [
    ("f.json", [], False), ("f.CSV", [], True), ("f.txt", [], False), ("f.csv", ["--format", "json"], False),
    ("f", ["--format", "csv"], True)])
def test_findings_format_follows_the_option_then_the_name(tmp_path, interrupted, capsys, name, options, is_csv):
    interrupted()
    capsys.readouterr()
    out = tmp_path / name
    assert main(["findings", "--db", str(tmp_path / "m.sqlite"), "--output", str(out), *options]) == 0
    captured = capsys.readouterr()
    assert "is incomplete" in captured.err and " not verified -> " in captured.out
    text = out.read_text(encoding="utf-8")
    if is_csv:
        assert text.startswith("\ufefftype;level;rule;") and "tls://localhost:3" in text
    else:
        doc = json.loads(text)
        assert doc["run_status"] == "incomplete"
        assert "tls://localhost:3" in {g["target"] for g in doc["not_verified"]}


def one_error_line(capsys):
    captured = capsys.readouterr()
    (line,) = captured.err.splitlines()
    assert captured.out == ""
    return line


@pytest.fixture
def no_scan(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("scan started")
    monkeypatch.setattr("cbom.cli.run_scan", forbidden)


def test_targets_file_that_is_not_utf8_is_one_error_line(tmp_path, no_scan, capsys):
    targets = tmp_path / "targets.txt"
    targets.write_bytes("scope localhost  # périmètre\n".encode("latin-1"))
    assert main(["scan", str(targets), "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "c.json")]) == 2
    assert one_error_line(capsys) == f"error: {targets} is not a UTF-8 text file"
    assert not (tmp_path / "m.sqlite").exists()


def test_missing_database_directory_is_one_error_line(tmp_path, no_scan, capsys):
    targets = tmp_path / "targets.txt"
    targets.write_text("scope localhost\ntls localhost:1\n")
    db = tmp_path / "nope" / "m.sqlite"
    assert main(["scan", str(targets), "--db", str(db), "--output", str(tmp_path / "c.json")]) == 2
    assert one_error_line(capsys) == f"error: database directory {db.parent} does not exist or is not a directory"


@pytest.mark.parametrize("command", ["scan", "export", "report"])
def test_corrupt_database_is_one_error_line_and_is_left_untouched(tmp_path, no_scan, capsys, command):
    db, targets, out = tmp_path / "m.sqlite", tmp_path / "targets.txt", tmp_path / "c.json"
    db.write_bytes(b"not a database, " * 100)
    targets.write_text("scope localhost\ntls localhost:1\n")
    args = ["scan", str(targets)] if command == "scan" else [command]
    assert main([*args, "--db", str(db), "--output", str(out)]) == 1
    assert one_error_line(capsys) == f"error: database {db}: file is not a database"
    assert db.read_bytes() == b"not a database, " * 100 and not out.exists()


@pytest.mark.parametrize("command", ["discover", "scan", "export", "report"])
def test_output_that_is_a_directory_is_refused_before_any_work(tmp_path, no_scan, capsys, command):
    db, targets, out = tmp_path / "m.sqlite", tmp_path / "targets.txt", tmp_path / "out"
    out.mkdir()
    targets.write_text("scope localhost\ntls localhost:1\n")
    args = {"discover": ["discover", "example.com", "--force"],
            "scan": ["scan", str(targets), "--db", str(db)], "export": ["export", "--db", str(db)], "report": ["report", "--db", str(db)]}[command]
    assert main([*args, "--output", str(out)]) == 2
    assert one_error_line(capsys) == f"error: output {out} is a directory"
    assert not db.exists()


def test_export_during_a_scan_is_one_snapshot_and_frees_the_database_before_writing(tmp_path, monkeypatch):
    import sqlite3
    import cbom.cli as cli
    db, out, uri = tmp_path / "m.sqlite", tmp_path / "e.json", "tls://localhost:1"
    store = ObservationStore(db)
    run_id = store.start_run("t", T0, [uri]).run_id
    store.close()

    def scan_ends(timeout):
        con = sqlite3.connect(db, timeout=timeout)
        try:
            with con:
                con.execute("INSERT INTO target_completions VALUES (?, ?, ?)", (run_id, uri, T0.isoformat()))
                con.execute("INSERT INTO run_completions VALUES (?, ?)", (run_id, T0.isoformat()))
            return True
        except sqlite3.OperationalError:
            return False
        finally:
            con.close()
    real_read, real_json, ended = ObservationStore.observations, cli.to_json, []

    def read_then_scan_ends(self, run):
        result = real_read(self, run)
        ended.append(scan_ends(timeout=0))
        return result

    def json_then_scan_ends(bom):
        ended.append(scan_ends(timeout=0))
        return real_json(bom)
    monkeypatch.setattr(ObservationStore, "observations", read_then_scan_ends)
    monkeypatch.setattr("cbom.cli.to_json", json_then_scan_ends)
    assert main(["export", "--db", str(db), "--output", str(out)]) == 0
    assert run_status(out) == ["incomplete"]
    assert [c["name"] for c in json.loads(out.read_text())["components"]] == [uri]
    assert ended == [False, True]  # a running scan is held up by the reading only, not by the export


def collecting(monkeypatch, collect):
    class Collector:
        name, kinds = "fake", {"tls": True}
    Collector.collect = lambda self, target, ctx: collect(target) or []
    monkeypatch.setattr("cbom.cli.build_collectors", lambda settings, scope=(): [Collector()])


def test_previous_output_is_removed_before_the_first_collection(tmp_path, monkeypatch):
    out, seen = tmp_path / "cbom.json", []
    out.write_text("previous")
    collecting(monkeypatch, lambda target: seen.append(out.exists()))
    assert scan(tmp_path, THREE) == 0
    assert seen == [False] * 3 and run_status(out) == ["complete"]


def test_refused_scan_keeps_the_previous_output(tmp_path, capsys):
    out = tmp_path / "cbom.json"
    out.write_text("previous")
    assert scan(tmp_path, "scope localhost\ntls example.org:443\n") == 2
    (tmp_path / "m.sqlite").write_bytes(b"not a database, " * 100)
    assert scan(tmp_path, THREE) == 1
    assert out.read_text() == "previous"


@pytest.mark.parametrize("args", [
    ["scan", "targets.txt", "--db", "m.sqlite", "--output", "targets.txt"],
    ["scan", "targets.txt", "--db", "m.sqlite", "--output", "./m.sqlite"],
    ["export", "--db", "m.sqlite", "--output", "m.sqlite"]])
def test_output_never_overwrites_an_input(tmp_path, monkeypatch, no_scan, capsys, args):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "targets.txt").write_text(THREE)
    ObservationStore(tmp_path / "m.sqlite").close()
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert main(args) == 2
    assert one_error_line(capsys).endswith(" is also an input of the command")
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


@pytest.mark.parametrize("suffix", ["-journal", "-wal", "-shm"])
@pytest.mark.parametrize("command", ["scan", "export", "report"])
@pytest.mark.parametrize("db", ["m.sqlite", "link"])
def test_output_is_never_a_working_file_of_the_database(tmp_path, monkeypatch, no_scan, capsys, command, suffix, db):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "targets.txt").write_text(THREE)
    ObservationStore(tmp_path / "m.sqlite").close()
    (tmp_path / "link").symlink_to("m.sqlite")
    output = tmp_path / f"m.sqlite{suffix}"  # SQLite puts it beside the real file
    output.write_bytes(b"")
    args = ["scan", "targets.txt"] if command == "scan" else [command]
    assert main([*args, "--db", db, "--output", str(output)]) == 2
    assert one_error_line(capsys) == f"error: output {output} is reserved for the database"
    assert output.exists()


def test_output_that_cannot_be_written_is_one_error_line(tmp_path, monkeypatch, capsys):
    make_old_database(tmp_path / "m.sqlite")

    def full(*args):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr("cbom.output.os.replace", full)
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "c.json")]) == 1
    assert capsys.readouterr().err.splitlines()[-1] == (
        f"error: cannot write {tmp_path / 'c.json'}: [Errno 28] No space left on device")


def test_sigterm_behaves_like_ctrl_c_and_exits_143(tmp_path, monkeypatch, capsys):
    import os
    import signal
    before = signal.getsignal(signal.SIGTERM)

    def terminate(target):
        if target.port == 2:
            os.kill(os.getpid(), signal.SIGTERM)
    collecting(monkeypatch, terminate)
    # The handler only replaces the default action while a scan runs.
    signal.signal(signal.SIGTERM, lambda *args: pytest.fail("SIGTERM was not handled by the scan"))
    try:
        mine = signal.getsignal(signal.SIGTERM)
        assert scan(tmp_path, THREE) == 143
        assert signal.getsignal(signal.SIGTERM) is mine
    finally:
        signal.signal(signal.SIGTERM, before)
    assert capsys.readouterr().err.splitlines()[-1] == "scan interrupted: 1/3 targets completed"
    assert run_status(tmp_path / "cbom.json") == ["incomplete"]


def test_interrupt_after_the_last_target_finishes_the_run(tmp_path, monkeypatch, capsys):
    import cbom.cli as cli
    real = cli._print_progress

    def interrupted(index, total, *rest):  # called between the last completion and the end of the run
        real(index, total, *rest)
        if index == total:
            raise KeyboardInterrupt
    monkeypatch.setattr("cbom.cli._print_progress", interrupted)
    collecting(monkeypatch, lambda target: None)
    assert scan(tmp_path, THREE) == 130
    assert capsys.readouterr().err.splitlines()[-1] == "scan interrupted: 3/3 targets completed"
    assert run_status(tmp_path / "cbom.json") == ["complete"]
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "e.json")]) == 0
    assert capsys.readouterr().err == ""


def test_database_error_during_a_scan_is_one_error_line(tmp_path, monkeypatch, capsys):
    import sqlite3
    real = ObservationStore.complete_target

    def full(self, run_id, target, finished_at):
        if target.endswith(":2"):
            raise sqlite3.OperationalError("database or disk is full")
        real(self, run_id, target, finished_at)
    collecting(monkeypatch, lambda target: None)
    with monkeypatch.context() as m:
        m.setattr(ObservationStore, "complete_target", full)
        assert scan(tmp_path, THREE) == 1
    captured = capsys.readouterr()
    assert captured.err.splitlines() == [
        "[1/3] tls://localhost:1 ok", f"error: database {tmp_path / 'm.sqlite'}: database or disk is full"]
    assert captured.out == "" and not (tmp_path / "cbom.json").exists()
    # What was stored before the error can still be exported, as an incomplete run.
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "e.json")]) == 0
    assert run_status(tmp_path / "e.json") == ["incomplete"]


def test_database_with_missing_tables_is_one_error_line(tmp_path, capsys):
    import sqlite3
    make_old_database(tmp_path / "m.sqlite")
    con = sqlite3.connect(tmp_path / "m.sqlite")
    con.execute("DROP TABLE observations")
    con.close()
    assert main(["export", "--db", str(tmp_path / "m.sqlite"), "--output", str(tmp_path / "e.json")]) == 1
    assert one_error_line(capsys) == f"error: database {tmp_path / 'm.sqlite'}: no such table: observations"


@pytest.mark.parametrize("column,value", [
    ("attributes_json", "{"), ("attributes_json", "[1]"), ("attributes_json", b"\xff"),
    ("kind", "nonsense"), ("method", "nonsense"), ("observed_at", "yesterday"), ("observed_at", "2026-01-01T00:00:00"),
    ("started_at", "yesterday"), ("started_at", "2026-01-01T00:00:00"), ("started_at", b"\xff")])
def test_damaged_row_is_one_error_line_and_keeps_the_previous_output(tmp_path, capsys, column, value):
    import sqlite3
    db, out = tmp_path / "m.sqlite", tmp_path / "e.json"
    make_old_database(db)
    out.write_text("previous")
    table = "runs" if column == "started_at" else "observations"
    con = sqlite3.connect(db)
    con.execute(f"UPDATE {table} SET {column} = ?", (value,))
    con.commit()
    con.close()
    assert main(["export", "--db", str(db), "--output", str(out)]) == 1
    row = f"run {OLD_RUN}" if table == "runs" else "observation 1"
    assert one_error_line(capsys).startswith(f"error: database {db}: damaged {row}: ")
    assert out.read_text() == "previous"


def test_invalid_cbom_is_one_error_line_and_keeps_the_previous_output(tmp_path, capsys, monkeypatch):
    from cbom.export.validate import CbomValidationError

    def refuse(text):
        raise CbomValidationError("$.components: odd")
    monkeypatch.setattr("cbom.export.cyclonedx.validate_cbom", refuse)
    db, out = tmp_path / "m.sqlite", tmp_path / "e.json"
    make_old_database(db)
    out.write_text("previous")
    assert main(["export", "--db", str(db), "--output", str(out)]) == 1
    warning, error = capsys.readouterr().err.splitlines()
    assert warning.startswith("warning: run ") and error == (
        f"error: the CBOM of {db} does not conform to CycloneDX 1.6 and was not written: $.components: odd")
    assert out.read_text() == "previous"


@pytest.mark.parametrize("command", ["scan", "discover"])
def test_system_without_dns_server_is_one_error_line(tmp_path, capsys, monkeypatch, command):
    import dns.resolver
    from cbom.net.dns import DnsPythonResolver

    def unconfigured(*args, **kwargs):
        raise dns.resolver.NoResolverConfiguration
    def forbidden(domain, **kw):
        raise AssertionError("crt.sh queried")
    monkeypatch.setattr(dns.resolver, "Resolver", unconfigured)
    monkeypatch.setattr("cbom.cli.DnsPythonResolver", DnsPythonResolver)
    monkeypatch.setattr("cbom.cli.fetch_ct_names", forbidden)
    if command == "scan":
        code = scan(tmp_path, f"scope localhost\ntls localhost:{free_port()}\n")
    else:
        code = main(["discover", "example.com", "--output", str(tmp_path / "t.txt")])
    assert code == 1 and one_error_line(capsys).startswith("error: no DNS server configured")
    assert not (tmp_path / "m.sqlite").exists()


@pytest.mark.parametrize("option,value,bounds", [
    *[("--interval", v, "0 and 3600") for v in ("-1", "nan", "inf", "1e400", "3601", "x")],
    *[("--timeout", v, "1 and 300") for v in ("0", "-1", "301", "2.5", "nan")],
    *[("--target-timeout", v, "10 and 86400") for v in ("9", "86401", "60.5")],
    *[("--jobs", v, "1 and 32") for v in ("0", "33", "x")]])
def test_option_out_of_bounds_is_refused_before_anything_is_removed(tmp_path, no_scan, capsys, option, value, bounds):
    targets, db, out = tmp_path / "targets.txt", tmp_path / "m.sqlite", tmp_path / "c.json"
    targets.write_text(THREE)
    out.write_text("previous")
    with pytest.raises(SystemExit) as stop:
        main(["scan", str(targets), "--db", str(db), "--output", str(out), option, value])
    assert stop.value.code == 2
    assert f"argument {option}: must be " in (err := capsys.readouterr().err)
    assert f"between {bounds}, not '{value}'" in err
    assert out.read_text() == "previous" and not db.exists()


@pytest.mark.parametrize("interval,timeout", [("0", "1"), ("3600", "300")])
def test_option_bounds_are_included(interval, timeout):
    from cbom.cli import _parser
    args = _parser().parse_args(["scan", "t", "--db", "d", "--output", "o",
                                 "--interval", interval, "--timeout", timeout])
    assert (args.interval, args.timeout) == (float(interval), int(timeout))


def test_missing_database_exit_codes_are_those_of_the_readme(tmp_path, monkeypatch, capsys):
    """scan creates the file but not its directory (2); export needs an existing database (1)."""
    collecting(monkeypatch, lambda target: None)
    (tmp_path / "t").write_text(THREE)

    def run(*args, db):
        return main([*args, "--db", str(db), "--output", str(tmp_path / "c.json")])
    new, nowhere = tmp_path / "new.sqlite", tmp_path / "nope" / "m.sqlite"
    assert [run("export", db=db) for db in (new, nowhere)] == [1, 1] and not new.exists()
    assert run("scan", str(tmp_path / "t"), "--interval", "0", db=nowhere) == 2
    assert run("scan", str(tmp_path / "t"), "--interval", "0", db=new) == 0 and new.is_file()


def test_report_of_an_old_database_warns_and_is_byte_identical(tmp_path, capsys):
    db, out, again = tmp_path / "old.sqlite", tmp_path / "r.html", tmp_path / "again.html"
    make_old_database(db)
    before = db.read_bytes()
    assert main(["report", "--db", str(db), "--output", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.err == f"warning: run {OLD_RUN} has no completion record: targets may be missing\n"
    # three TLS controls and DANE of the one unreachable service
    assert captured.out == f"0 findings (0 high, 0 medium, 0 info), 4 not verified -> {out}\n"
    assert out.read_text().startswith("<!DOCTYPE html>")
    assert main(["report", "--db", str(db), "--output", str(again), "--run", OLD_RUN]) == 0
    assert again.read_bytes() == out.read_bytes() and db.read_bytes() == before


def test_report_counts_findings_by_level(tmp_path, interrupted, capsys):
    interrupted()
    capsys.readouterr()
    out = tmp_path / "r.html"
    assert main(["report", "--db", str(tmp_path / "m.sqlite"), "--output", str(out)]) == 0
    captured = capsys.readouterr()
    (warning,) = captured.err.splitlines()
    assert warning.endswith(" is incomplete: 1/3 targets completed")
    # TLS 1.2 without TLS 1.3 on the finished target; 3 targets x 4 controls, of which TLS versions on :1 is verified
    assert captured.out == f"1 findings (0 high, 0 medium, 1 info), 11 not verified -> {out}\n"


@pytest.mark.parametrize("command", ["export", "report"])
def test_report_fails_like_export(tmp_path, leaf, capsys, command):
    db, out = tmp_path / "m.sqlite", tmp_path / "out"
    assert main([command, "--db", str(db), "--output", str(out)]) == 1
    assert f"no such database: {db}" in capsys.readouterr().err
    ObservationStore(db).close()
    assert main([command, "--db", str(db), "--output", str(out)]) == 1
    assert "no scan run" in capsys.readouterr().err
    make_old_database(tmp_path / "old.sqlite")
    assert main([command, "--db", str(tmp_path / "old.sqlite"), "--output", str(out), "--run", "nope"]) == 1
    assert "unknown run" in capsys.readouterr().err
    assert main([command, "--db", str(db), "--output", str(db)]) == 2
    assert capsys.readouterr().err.endswith(" is also an input of the command\n")
    assert not out.exists()


def test_scan_summary_goes_to_stderr_when_the_output_is_a_device(tmp_path, capsys):
    targets = tmp_path / "targets.txt"
    targets.write_text(f"scope localhost\ntls localhost:{free_port()}\n")
    assert main(["scan", str(targets), "--db", str(tmp_path / "m.sqlite"), "--output", "/dev/null",
                 "--interval", "0"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and "2 observations (1 undetermined) -> /dev/null" in captured.err
