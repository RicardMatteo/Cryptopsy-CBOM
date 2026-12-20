import pytest

from cbom.net.resolve import NameResolutionError, resolve_absolute
from helpers.sysresolver import SystemResolver


def test_only_the_absolute_name_is_looked_up(monkeypatch):
    system = SystemResolver(monkeypatch, {"www.example.com.": ["192.0.2.1"]})
    assert resolve_absolute("www.example.com") == ("192.0.2.1",)
    assert system.names == ["www.example.com."]


def test_dead_name_fails_without_a_relative_lookup(monkeypatch):
    # A `search` domain answers relative names only: the stand-in does the same here.
    system = SystemResolver(monkeypatch, {"dead.example.com": ["127.0.0.1"]})
    with pytest.raises(NameResolutionError, match="dead.example.com: Name or service not known"):
        resolve_absolute("dead.example.com")
    assert system.names == ["dead.example.com."]


def test_ipv4_comes_first_and_duplicates_are_dropped(monkeypatch):
    SystemResolver(monkeypatch, {"a.example.com.": ["2001:db8::1", "192.0.2.2", "192.0.2.1", "192.0.2.2"]})
    assert resolve_absolute("a.example.com") == ("192.0.2.2", "192.0.2.1", "2001:db8::1")


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "localhost."])
def test_localhost_is_loopback_without_any_lookup(monkeypatch, host):
    system = SystemResolver(monkeypatch, {})
    assert resolve_absolute(host) == ("127.0.0.1", "::1")
    assert system.names == []


def test_ip_address_is_used_as_is_but_not_its_legacy_spellings(monkeypatch):
    system = SystemResolver(monkeypatch, {})
    assert resolve_absolute("192.0.2.7") == ("192.0.2.7",)
    assert system.names == []
    with pytest.raises(NameResolutionError):
        resolve_absolute("127.1")  # libc would read 127.0.0.1
    assert system.names == ["127.1."]


@pytest.mark.parametrize("host", ["", ".", "a..example.com", "a" * 64 + ".example.com"])
def test_unusable_name_is_a_resolution_error(host):
    with pytest.raises(NameResolutionError):
        resolve_absolute(host)


def test_empty_answer_is_a_resolution_error(monkeypatch):
    SystemResolver(monkeypatch, {"a.example.com.": []})
    with pytest.raises(NameResolutionError, match="no address"):
        resolve_absolute("a.example.com")
