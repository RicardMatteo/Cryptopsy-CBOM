import pytest
from cbom.core.scope import (OutOfScopeError, ScopeGuard, Target, TargetsFileError,
                             in_scope, normalize_host, parse_targets_file)
from helpers.factories import KINDS

GOOD = """# reviewed by consultant
scope example.com
dns example.com
tls www.example.com:443   # crt.sh
smtp MX1.Example.com.:25
tls www.example.com:443
"""

def test_parses_scope_and_targets():
    tf = parse_targets_file(GOOD, kinds=KINDS)
    assert tf.scope == ("example.com",)
    assert tf.targets == (Target("dns", "example.com"), Target("tls", "www.example.com", 443),
                          Target("smtp", "mx1.example.com", 25))

def test_target_uri():
    assert Target("smtp", "mx1.example.com", 25).uri == "smtp://mx1.example.com:25"
    assert Target("dns", "example.com").uri == "dns://example.com"

@pytest.mark.parametrize("line,message", [
    ("tls evilexample.com:443", "out of scope"),        # Review Focus 5
    ("tls www.example.org:443", "out of scope"),        # Review Focus 5
    ("htps www.example.com:443", "unknown kind"),
    ("tls www.example.com", "port required"),
    ("dns example.com:53", "no port"),
    ("tls www.example.com:44 3", "expected"),
    ("tls www.example.com:70000", "invalid port"),
    ("tls *.example.com:443", "invalid host"),
])
def test_bad_line_reports_its_number(line, message):
    with pytest.raises(TargetsFileError, match=message) as err:
        parse_targets_file(f"scope example.com\n# comment\n{line}\n", kinds=KINDS)
    assert err.value.line_no == 3

def test_file_without_scope_is_rejected():
    with pytest.raises(TargetsFileError) as err:
        parse_targets_file("tls www.example.com:443\n", kinds=KINDS)
    assert str(err.value) == "no scope line" and err.value.line_no is None

@pytest.mark.parametrize("scope", ["com", "co.uk", "GOUV.fr.", "github.io", "corp"])
def test_public_suffix_is_no_scope(scope):
    text = f"scope example.com\nscope {scope}\ntls www.example.com:443\n"
    with pytest.raises(TargetsFileError, match="public suffix") as err:
        parse_targets_file(text, kinds=KINDS)
    assert err.value.line_no == 2
    assert len(parse_targets_file(text, kinds=KINDS, any_scope=True).scope) == 2  # a scan already done


@pytest.mark.parametrize("scope", ["example.co.uk", "client.github.io", "localhost", "127.0.0.1", "xn--bcher-kva.example"])
def test_owned_domain_is_a_scope(scope):
    assert parse_targets_file(f"scope {scope}\ntls {scope}:443\n", kinds=KINDS).scope == (scope,)


def test_in_scope_is_label_based():
    assert in_scope("a.b.example.com", ["example.com"])
    assert in_scope("example.com", ["example.com"])
    assert not in_scope("evilexample.com", ["example.com"])
    assert not in_scope("example.com.evil.org", ["example.com"])

def test_normalize_host():
    assert normalize_host("  MX1.Example.com. ") == "mx1.example.com"
    assert in_scope("WWW.Example.COM.", ["Example.com."])

def test_guard_rejects_unapproved_target():
    guard = ScopeGuard([Target("tls", "www.example.com", 443)])
    guard.check(Target("tls", "www.example.com", 443))
    with pytest.raises(OutOfScopeError):
        guard.check(Target("tls", "www.example.com", 8443))


def test_targets_file_ssh_requires_port():
    with pytest.raises(TargetsFileError, match="port required for ssh"):
        parse_targets_file("scope example.com\nssh bastion.example.com\n", kinds=KINDS)
    tf = parse_targets_file("scope example.com\nssh bastion.example.com:22\n", kinds=KINDS)
    assert tf.targets == (Target("ssh", "bastion.example.com", 22),)
    assert tf.targets[0].uri == "ssh://bastion.example.com:22"
