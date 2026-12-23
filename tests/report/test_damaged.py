"""Rows of a damaged database: a value of the wrong type is unknown, never an error and never a finding."""
import copy
import json
from datetime import timedelta

import pytest

from cbom.core.model import AssetKind
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.export.cyclonedx import build_bom, to_json
from cbom.report.html import render
from cbom.report.model import NOT_RECORDED, build_report
from helpers.factories import T0, make_observation

A, DNS = "tls://a.example.com:443", "dns://example.com"
RUN = RunInfo("ab" * 16, T0, "scope example.com\ntls a.example.com 443\ndns example.com\n")


def obs(kind, key, target, **attributes):
    return make_observation(kind=kind, key=key, target=target, weak=False, attributes=attributes)


def sound():
    """Everything readable, nothing to report."""
    return {
        "cert": obs(AssetKind.CERTIFICATE, "cert:sha256:aa", A, subject="CN=a.example.com", issuer="CN=CA",
                    common_name="a.example.com", san_dns=["a.example.com"], position="leaf",
                    not_before=T0.isoformat(), not_after=(T0 + timedelta(days=90)).isoformat(), serial="1",
                    signature_algorithm={"name": "ecdsa-with-SHA256", "oid": "1.2.840.10045.4.3.2"},
                    public_key={"algorithm": "EC", "size": 256, "curve": "secp256r1", "spki_sha256": "cd"}),
        "protocol": obs(AssetKind.PROTOCOL, f"protocol:{A}:TLSv1.3", A, version="TLSv1.3", address="192.0.2.1",
                        endpoint="a.example.com:443",
                        cipher_suites=[{"name": "TLS_AES_128_GCM_SHA256"}]),
        "group": obs(AssetKind.TLS_GROUP, "tls-group:X25519MLKEM768", A, group="X25519MLKEM768",
                     group_type="post-quantum-hybrid", pqc="hybrid"),
        "dane": obs(AssetKind.DANE, "dane:_443._tcp.a.example.com", A, name="_443._tcp.a.example.com", present=True,
                    records=[{"usage": 3, "selector": 1, "matching_type": 1, "data": "aa"}], dnssec="signed"),
        "zone": obs(AssetKind.DNSSEC_ZONE, "dnssec:example.com", DNS, domain="example.com", present=True,
                    ds_records=["1 13 2 aa"]),
        "dnskey": obs(AssetKind.DNSSEC_KEY, "dnskey:example.com:1", DNS, domain="example.com", algorithm=13,
                      algorithm_name="ECDSAP256SHA256", size=256, role="KSK", key_tag=1, flags=257),
        "dkim": obs(AssetKind.DKIM_KEY, "dkim:example.com:s", DNS, domain="example.com", selector="s",
                    algorithm="Ed25519", size=256, revoked=False),
        "spf": obs(AssetKind.MAIL_POLICY, "spf:example.com", DNS, policy="spf", domain="example.com", present=True,
                   records=["v=spf1 -all"]),
        "dmarc": obs(AssetKind.MAIL_POLICY, "dmarc:example.com", DNS, policy="dmarc", domain="example.com",
                     present=True, dmarc_policy="reject", records=["v=DMARC1; p=reject"]),
        "mta-sts": obs(AssetKind.MAIL_POLICY, "mta-sts:example.com", DNS, policy="mta-sts", domain="example.com",
                       present=True, records=["v=STSv1; id=1"], sts_policy={"mode": "enforce", "mx": ["mx"]}),
        "tls-rpt": obs(AssetKind.MAIL_POLICY, "tls-rpt:example.com", DNS, policy="tls-rpt", domain="example.com",
                       present=True, records=["v=TLSRPTv1;"]),
    }


def damaged(row, path, value):
    """`sound()` with one attribute, or one field inside it ("a.b", "a.0.b"), replaced."""
    rows = sound()
    attributes = copy.deepcopy(rows[row].attributes)
    *inside, last = path.split(".")
    holder = attributes
    for step in inside:
        holder = holder[int(step)] if isinstance(holder, list) else holder[step]
    holder[int(last) if isinstance(holder, list) else last] = value
    rows[row] = make_observation(kind=rows[row].kind, key=rows[row].key, target=rows[row].target, weak=False,
                                 attributes=attributes)
    return list(rows.values())


def build(observations):
    return build_report(observations, RUN, RunState(RunStatus.COMPLETE, 2))


def test_the_sound_rows_give_nothing_to_report():
    result = build(list(sound().values()))
    assert result.findings == () and result.gaps == ()
    assert all(c.unverified == 0 for c in result.coverage)


DAMAGE = [
    ("cert", "public_key", "RSA"), ("cert", "public_key", {"algorithm": "RSA", "size": "1024"}),
    ("cert", "public_key", {"algorithm": "RSA", "size": 1024.0}), ("cert", "public_key.size", "1024"),
    ("cert", "public_key.algorithm", ["RSA"]),
    ("cert", "public_key.spki_sha256", ["cd"]), ("cert", "public_key.curve", ["x"]),
    ("cert", "signature_algorithm", "sha1"), ("cert", "signature_algorithm.name", ["sha1"]),
    ("cert", "not_after", 5), ("cert", "not_after", ["2020-01-01"]), ("cert", "common_name", ["a"]),
    ("cert", "san_dns", "a.example.com"), ("cert", "subject", ["x"]), ("cert", "issuer", {"x": 1}),
    ("cert", "position", ["leaf"]),
    ("protocol", "version", ["TLSv1.0"]), ("protocol", "cipher_suites", ["TLS_RSA_WITH_AES"]),
    ("protocol", "cipher_suites", "TLS_RSA_WITH_AES"), ("protocol", "cipher_suites.0.name", ["TLS_RSA_WITH_AES"]),
    ("protocol", "address", ["192.0.2.1"]), ("protocol", "gaps", "x: y"), ("protocol", "gaps", [1, None]),
    ("group", "group", ["x"]), ("group", "group_type", ["x"]), ("group", "pqc", ["none"]),
    ("dane", "records", ["a"]), ("dane", "records", "a"), ("dane", "records.0.selector", [1]),
    ("dane", "dnssec", ["unsigned"]), ("dane", "name", ["x"]), ("dane", "present", "yes"),
    ("zone", "ds_records", "x"), ("zone", "ds_records", [1]), ("zone", "domain", ["example.com"]),
    ("zone", "present", 1),
    ("dnskey", "algorithm", [5]), ("dnskey", "algorithm", "5"), ("dnskey", "size", "1024"),
    ("dnskey", "key_tag", [1]), ("dnskey", "role", ["KSK"]), ("dnskey", "domain", ["x"]),
    ("dkim", "selector", ["s"]), ("dkim", "algorithm", ["RSA"]), ("dkim", "size", "1024"),
    ("dkim", "revoked", "no"), ("dkim", "domain", 5),
    ("spf", "records", "v=spf1"), ("spf", "records", [1]), ("spf", "policy", ["spf"]),
    ("dmarc", "dmarc_policy", 1), ("dmarc", "dmarc_policy", ["none"]), ("dmarc", "domain", ["example.com"]),
    ("dmarc", "present", "no"), ("dmarc", "records", [None]),
    ("mta-sts", "sts_policy", "x"), ("mta-sts", "sts_policy.mx", "mx"), ("mta-sts", "sts_policy.mx", [1]),
    ("mta-sts", "sts_policy.mode", ["enforce"]), ("mta-sts", "sts_policy_reason", [1]),
]


@pytest.mark.parametrize("row, path, value", DAMAGE)
def test_damaged_value_is_unknown(row, path, value):
    result = build(damaged(row, path, value))
    html = render(result)
    assert result.findings == ()
    assert "<html" in html


def exported(observations):
    """bom-ref -> (cbom:status, reason) of the CBOM."""
    components = json.loads(to_json(build_bom(observations, RUN)))["components"]
    properties = {c["bom-ref"]: {p["name"]: p["value"] for p in c["properties"]} for c in components}
    return {ref: (p["cbom:status"], p.get("cbom:undetermined_reason")) for ref, p in properties.items()}


def test_the_sound_rows_are_all_exported_as_determined():
    assert {status for status, _ in exported(list(sound().values())).values()} == {"determined"}


@pytest.mark.parametrize("row, path, value", [*DAMAGE, ("protocol", "gaps", 5)])
def test_damaged_value_never_costs_the_rest_of_the_cbom(row, path, value):
    result = exported(damaged(row, path, value))
    others = {o.key for name, o in sound().items() if name != row}
    assert sound()[row].key in result and all(result[key] == ("determined", None) for key in others)


@pytest.mark.parametrize("row, path, value", [
    ("cert", "public_key", "RSA"), ("cert", "signature_algorithm.name", ["sha1"]), ("protocol", "version", ["x"]),
    ("dnskey", "size", "1024"), ("spf", "records", [1])])
def test_row_that_cannot_be_exported_is_a_gap_of_the_cbom(row, path, value):
    assert exported(damaged(row, path, value))[sound()[row].key] == (
        "undetermined", "stored observation could not be read")


@pytest.mark.parametrize("row, path, value, control, table, column", [
    ("cert", "signature_algorithm", "sha1", "Certificats", "certificats", 4),
    ("cert", "public_key", "RSA", "Certificats", "certificats", 3),
    ("protocol", "version", ["TLSv1.0"], "Versions de TLS", "protocoles", 1),
    ("group", "pqc", ["none"], "Échange de clés", "groupes", 2),
    ("dmarc", "dmarc_policy", 1, "SPF et DMARC", "dmarc", 2),
    ("dmarc", "present", "no", "SPF et DMARC", "dmarc", 1),
    ("mta-sts", "sts_policy.mx", [1], "MTA-STS", "mta-sts", 4),
    ("dane", "records", ["a"], "DANE", "dane", 2),
])
def test_damaged_value_is_shown_as_not_recorded_and_never_verified(row, path, value, control, table, column):
    result = build(damaged(row, path, value))
    assert {c.control for c in result.coverage if c.unverified} >= {control}
    (shown,) = (r for t in result.inventory if t.id == table for r in t.rows
                if r[column] == NOT_RECORDED or table == "mta-sts" and r[0] == "MTA-STS")
    assert shown[column] == NOT_RECORDED
