import pytest

from cbom.net.resolve import NameResolutionError, NonPublicAddressError, is_public, resolve_absolute
from helpers.sysresolver import SystemResolver


def test_only_the_absolute_name_is_looked_up(monkeypatch):
    system = SystemResolver(monkeypatch, {"www.example.com.": ["8.8.4.1"]})
    assert resolve_absolute("www.example.com") == ("8.8.4.1",)
    assert system.names == ["www.example.com."]


def test_dead_name_fails_without_a_relative_lookup(monkeypatch):
    # A `search` domain answers relative names only: the stand-in does the same here.
    system = SystemResolver(monkeypatch, {"dead.example.com": ["127.0.0.1"]})
    with pytest.raises(NameResolutionError, match="dead.example.com: Name or service not known"):
        resolve_absolute("dead.example.com")
    assert system.names == ["dead.example.com."]


def test_ipv4_comes_first_and_duplicates_are_dropped(monkeypatch):
    SystemResolver(monkeypatch, {"a.example.com.": ["2001:4860::1", "8.8.4.2", "8.8.4.1", "8.8.4.2"]})
    assert resolve_absolute("a.example.com") == ("8.8.4.2", "8.8.4.1", "2001:4860::1")


@pytest.mark.parametrize("address", [
    "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "127.0.0.1", "0.0.0.0", "224.0.0.1",
    "::1", "fe80::1", "fd00::1", "ff02::1", "::ffff:10.0.0.1"])
def test_name_leading_only_to_a_non_public_address_is_refused(monkeypatch, address):
    SystemResolver(monkeypatch, {"a.example.com.": [address]})
    assert not is_public(address)
    with pytest.raises(NonPublicAddressError) as err:
        resolve_absolute("a.example.com")
    assert err.value.cause == f"non-public address refused: a.example.com: {address}"
    assert resolve_absolute("a.example.com", allow_private=True) == (address,)


def test_non_public_addresses_are_dropped_beside_a_public_one(monkeypatch):
    SystemResolver(monkeypatch, {"a.example.com.": ["10.0.0.1", "8.8.4.1", "fd00::1"]})
    assert resolve_absolute("a.example.com") == ("8.8.4.1",)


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
