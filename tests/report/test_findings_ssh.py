import pytest

from cbom.core.model import AssetKind
from cbom.report.findings import evaluate
from cbom.report.rules import RULES, RULES_VERSION, Level
from helpers.factories import make_observation

S = "ssh://bastion.example.com:22"
KEXINIT = {"kex": [], "host_key": [], "ciphers_c2s": [], "ciphers_s2c": [], "macs_c2s": [], "macs_s2c": []}


def obs(kind, key, determined=True, target=S, **attributes):
    return make_observation(kind=kind, key=key, target=target, determined=determined, attributes=attributes)


def server(version="2.0", kexinit=True, target=S, determined=True):
    attrs = {"protocol_version": version, "banner": f"SSH-{version}-OpenSSH_9.9"}
    if kexinit:
        attrs["kexinit"] = dict(KEXINIT)
    return obs(AssetKind.SSH_SERVER, f"ssh-server:{target}", determined, target, **attrs)


def alg(name, role, target=S, **kw):
    attrs = {"name": name, "roles": [role], **kw}
    if role == "kex":
        attrs["pqc"] = kw.get("pqc", "none")
    return obs(AssetKind.SSH_ALGORITHM, f"ssh-alg:{target}:{name}", True, target, **attrs)


def host_key(type_="rsa-sha2-512", algorithm="RSA", size=3072, target=S, **kw):
    return obs(AssetKind.SSH_HOST_KEY, f"ssh-hostkey:{target}:{type_}", True, target, type=type_,
               announced=[type_], algorithm=algorithm, size=size, fingerprint_sha256="SHA256:x", **kw)


def ids(*observations):
    return {f.rule.id for f in evaluate(observations)}


def found(*observations):
    return {f.rule.id: f for f in evaluate(observations)}


GOOD = [server(), alg("curve25519-sha256", "kex"), alg("aes256-ctr", "cipher"),
        alg("hmac-sha2-256-etm@openssh.com", "mac"), alg("ssh-ed25519", "host-key")]
GOOD_WITH_PQ = [server(), alg("mlkem768x25519-sha256", "kex", pqc="hybrid"), *GOOD[2:]]


@pytest.mark.parametrize("rule, name, role", [
    ("ssh-kex-weak", "diffie-hellman-group1-sha1", "kex"),
    ("ssh-kex-weak", "rsa1024-sha1", "kex"),
    ("ssh-kex-weak", "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==", "kex"),
    ("ssh-cipher-weak", "arcfour", "cipher"),
    ("ssh-cipher-weak", "arcfour256", "cipher"),
    ("ssh-cipher-weak", "3des-cbc", "cipher"),
    ("ssh-cipher-weak", "blowfish-cbc", "cipher"),
    ("ssh-cipher-weak", "cast128-cbc", "cipher"),
    ("ssh-cipher-weak", "idea-cbc", "cipher"),
    ("ssh-cipher-weak", "des-cbc", "cipher"),
    ("ssh-cipher-weak", "none", "cipher"),
    ("ssh-cipher-weak", "3des-ctr", "cipher"),
    ("ssh-cipher-weak", "blowfish-ctr", "cipher"),
    ("ssh-cipher-weak", "cast128-ctr", "cipher"),
    ("ssh-cipher-weak", "idea-ctr", "cipher"),
    ("ssh-cipher-cbc", "aes128-cbc", "cipher"),
    ("ssh-cipher-cbc", "aes192-cbc", "cipher"),
    ("ssh-cipher-cbc", "aes256-cbc", "cipher"),
    ("ssh-cipher-cbc", "rijndael-cbc@lysator.liu.se", "cipher"),
    ("ssh-dss", "ssh-dss", "host-key"),
    ("ssh-sha1-kex", "diffie-hellman-group14-sha1", "kex"),
    ("ssh-sha1-kex", "diffie-hellman-group-exchange-sha1", "kex"),
    ("ssh-sha1-kex", "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==", "kex"),
    ("ssh-sha1-hostkey", "ssh-rsa", "host-key"),
    ("ssh-sha1-hostkey", "ssh-rsa-cert-v01@openssh.com", "host-key"),
    ("ssh-dss", "ssh-dss-cert-v01@openssh.com", "host-key"),
    ("ssh-mac-weak", "hmac-md5", "mac"),
    ("ssh-mac-weak", "hmac-md5-etm@openssh.com", "mac"),
    ("ssh-mac-weak", "umac-64@openssh.com", "mac"),
    ("ssh-mac-sha1", "hmac-sha1", "mac"),
    ("ssh-mac-sha1", "hmac-sha1-96", "mac"),
    ("ssh-mac-sha1", "hmac-sha1-etm@openssh.com", "mac"),
])
def test_rule_fires_on_what_the_server_announces(rule, name, role):
    result = found(*GOOD, alg(name, role))
    assert rule in result
    place = result[rule].places[0]
    assert place.target == S and name in place.detail


@pytest.mark.parametrize("rule", ["ssh-v1", "ssh-kex-weak", "ssh-cipher-weak", "ssh-cipher-cbc", "ssh-dss",
                                  "ssh-sha1-kex", "ssh-sha1-hostkey", "ssh-mac-weak", "ssh-mac-sha1",
                                  "rsa-short", "rsa-2030"])
def test_modern_server_triggers_nothing(rule):
    assert rule not in ids(*GOOD_WITH_PQ, host_key("ssh-ed25519", "Ed25519", None))


def test_subjects_are_french_roles():
    result = found(alg("diffie-hellman-group1-sha1", "kex"), alg("3des-cbc", "cipher"),
                   alg("hmac-md5", "mac"), alg("ssh-dss", "host-key"), server("1.99"))
    assert result["ssh-kex-weak"].places[0].subject == "Échange de clés SSH"
    assert result["ssh-cipher-weak"].places[0].subject == "Chiffrements SSH"
    assert result["ssh-mac-weak"].places[0].subject == "MAC SSH"
    assert result["ssh-dss"].places[0].subject == "Algorithmes de clé d'hôte SSH"
    assert result["ssh-v1"].places[0].subject == "Version SSH"


def test_detail_lists_sorted_names_once_per_target():
    result = found(alg("hmac-md5", "mac"), alg("umac-64@openssh.com", "mac"))
    (place,) = result["ssh-mac-weak"].places
    assert place.detail == "hmac-md5, umac-64@openssh.com"


def test_names_are_judged_by_their_role():
    assert "ssh-cipher-weak" not in ids(alg("none", "mac"))


def test_cbc_is_not_weak():
    assert ids(alg("aes128-cbc", "cipher")) == {"ssh-cipher-cbc"}
    assert ids(alg("3des-cbc", "cipher")) == {"ssh-cipher-weak"}


def test_mac_sha1_is_not_weak():
    assert ids(alg("hmac-sha1-etm@openssh.com", "mac")) == {"ssh-mac-sha1"}
    assert ids(alg("hmac-md5-etm@openssh.com", "mac")) == {"ssh-mac-weak"}
    assert ids(alg("umac-64@openssh.com", "mac")) == {"ssh-mac-weak"}


@pytest.mark.parametrize("name", ["diffie-hellman-group1-sha1", "rsa1024-sha1", "gss-group1-sha1-abc="])
def test_sha1_kex_does_not_repeat_the_weak_kex(name):
    assert ids(alg(name, "kex")) == {"ssh-kex-weak"}


@pytest.mark.parametrize("version, fires", [("1.99", True), ("1.5", True), ("1.3", True), ("2.0", False)])
def test_ssh_199_and_15_trigger_v1(version, fires):
    assert ("ssh-v1" in ids(server(version))) is fires


def test_dsa_host_key_triggers_ssh_dss_even_without_the_name():
    result = found(host_key("ssh-dss", "DSA", 1024))
    place = result["ssh-dss"].places[0]
    assert (place.subject, place.detail) == ("clé d'hôte ssh-dss", "DSA 1024 bits")


def test_rsa_host_key_sizes():
    short = found(host_key("rsa-sha2-512", size=1024))
    assert "rsa-short" in short and short["rsa-short"].places[0].subject == "clé d'hôte rsa-sha2-512"
    assert "rsa-2030" in found(host_key("rsa-sha2-512", size=2048))
    assert not ids(host_key("rsa-sha2-512", size=3072)) & {"rsa-short", "rsa-2030"}
    assert not ids(host_key("ecdsa-sha2-nistp256", "ECDSA", None)) & {"rsa-short", "rsa-2030"}


def test_pqc_none_for_classic_only_server():
    result = found(*GOOD)
    place = result["pqc-none"].places[0]
    assert (place.target, place.subject, place.detail) == (S, "Échange de clés SSH", "curve25519-sha256")


def test_pqc_none_not_with_a_hybrid_method():
    assert "pqc-none" not in ids(*GOOD_WITH_PQ, alg("curve25519-sha256", "kex"))


def test_unknown_kex_never_pqc_none():
    assert "pqc-none" not in ids(*GOOD, alg("future-kex-sha256", "kex", pqc="unknown"))


def test_pseudo_names_absent_still_allows_pqc_none():
    """Pseudo names are never algorithms: a server announcing only them plus classic methods is decided."""
    srv = obs(AssetKind.SSH_SERVER, f"ssh-server:{S}", True, S, protocol_version="2.0", banner="x",
              kexinit=dict(KEXINIT), extensions=["ext-info-s", "kex-strict-s-v00@openssh.com"])
    assert "pqc-none" in ids(srv, alg("curve25519-sha256", "kex"))


def test_unread_kexinit_never_pqc_none():
    assert "pqc-none" not in ids(server(kexinit=False), alg("curve25519-sha256", "kex"))


def _truncated_server(**extra):
    srv = server()
    return obs(AssetKind.SSH_SERVER, srv.key, True, S, **{**srv.attributes, **extra})


def test_truncated_kex_list_never_pqc_none():
    classic = [alg(f"classic-{i}-sha256", "kex") for i in range(128)]
    srv = _truncated_server(truncated_lists=["kex"], gaps=["kexinit: kex list truncated at 128 names"])
    assert "pqc-none" not in ids(srv, *classic, *GOOD[2:])
    only_listed = _truncated_server(truncated_lists=["kex"])
    assert "pqc-none" not in ids(only_listed, *classic)
    only_gap = _truncated_server(gaps=["kexinit: kex list truncated at 128 names"])
    assert "pqc-none" not in ids(only_gap, *classic)


def test_truncated_other_list_still_allows_pqc_none():
    srv = _truncated_server(truncated_lists=["ciphers_c2s"], gaps=["kexinit: ciphers_c2s list truncated at 128 names"])
    assert "pqc-none" in ids(srv, alg("curve25519-sha256", "kex"))


def test_damaged_kex_row_never_pqc_none():
    damaged = obs(AssetKind.SSH_ALGORITHM, f"ssh-alg:{S}:bad", True, S, name=3, roles=["kex"])
    assert "pqc-none" not in ids(*GOOD, damaged)
    assert "pqc-none" in ids(*GOOD)


def test_no_kex_never_pqc_none():
    assert "pqc-none" not in ids(server(), alg("aes256-ctr", "cipher"))


def test_undetermined_ssh_never_triggers():
    gaps = [obs(AssetKind.SSH_ALGORITHM, f"ssh-alg:{S}:unknown", False, reason="x"),
            obs(AssetKind.SSH_HOST_KEY, f"ssh-hostkey:{S}:unknown", False, reason="x"),
            server(kexinit=False)]
    assert ids(*gaps) == set()
    assert "pqc-none" not in ids(*GOOD, gaps[0])  # an unread algorithm list leaves the question open
    assert "pqc-none" not in ids(server(determined=False), alg("curve25519-sha256", "kex"))


def test_damaged_rows_are_unknown_not_errors():
    bad = [obs(AssetKind.SSH_ALGORITHM, "ssh-alg:a", name=3, roles="kex"),
           obs(AssetKind.SSH_SERVER, "ssh-server:a", protocol_version=2, kexinit="x"),
           obs(AssetKind.SSH_HOST_KEY, "ssh-hostkey:a", algorithm="RSA", size="big", type=None)]
    assert ids(*bad) == set()


def test_rules_are_registered_by_level():
    new = {"ssh-v1", "ssh-kex-weak", "ssh-cipher-weak", "ssh-dss", "ssh-cipher-cbc", "ssh-sha1-kex",
           "ssh-sha1-hostkey", "ssh-mac-weak", "ssh-mac-sha1"}
    by_id = {r.id: r for r in RULES}
    assert new <= by_id.keys() and RULES_VERSION == "2026-12-21"
    for rule in ("ssh-v1", "ssh-kex-weak", "ssh-cipher-weak", "ssh-dss"):
        assert by_id[rule].level is Level.HIGH
    for rule in ("ssh-cipher-cbc", "ssh-sha1-kex", "ssh-sha1-hostkey", "ssh-mac-weak"):
        assert by_id[rule].level is Level.MEDIUM
    assert by_id["ssh-mac-sha1"].level is Level.INFO


def test_ssh_mac_sha1_text_does_not_claim_anssi_forbids():
    rule = next(r for r in RULES if r.id == "ssh-mac-sha1")
    assert "interdit" not in rule.why.lower() and "interdit" not in rule.title.lower()
    assert any("DAT-NT-007" in s.label for s in rule.sources)


def test_texts_say_announced_and_name_the_directive():
    directives = {"ssh-kex-weak": "KexAlgorithms", "ssh-sha1-kex": "KexAlgorithms",
                  "ssh-cipher-weak": "Ciphers", "ssh-cipher-cbc": "Ciphers",
                  "ssh-mac-weak": "MACs", "ssh-mac-sha1": "MACs",
                  "ssh-dss": "HostKeyAlgorithms", "ssh-sha1-hostkey": "HostKeyAlgorithms"}
    by_id = {r.id: r for r in RULES}
    for rule_id, directive in directives.items():
        assert directive in by_id[rule_id].action
        assert "annonce" in by_id[rule_id].why


def test_ssh_sources_carry_the_published_labels():
    by_id = {r.id: r for r in RULES}
    labels = {s.label for s in by_id["ssh-v1"].sources}
    assert "ANSSI DAT-NT-007, Recommandations pour un usage sécurisé d'(Open)SSH, v1.3 (17/08/2015)" in labels
    assert any(s.label == "ANSSI-FT-116, Transition post-quantique de SSHv2, v1.0 (02/02/2026)"
               for s in by_id["pqc-none"].sources)
    assert any(s.reference == "R8" for s in by_id["rsa-short"].sources)
