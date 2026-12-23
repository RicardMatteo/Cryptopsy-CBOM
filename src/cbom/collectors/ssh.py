"""SSH server inventory without authentication: identification, KEXINIT lists, host keys.

One connection reads the identification string and the server's KEXINIT; then one
connection per host-key format (at most `MAX_HOST_KEY_CONNECTIONS`) asks for that key.
Every connection goes to the one address that answered the first, sequentially, with
a pause before each attempt after the first.
"""
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from types import ModuleType
from typing import Protocol

from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.scope import Target
from cbom.net import sshclient
from cbom.net.resolve import NameResolutionError, resolve_absolute
from cbom.net.sshclient import ConnectFailed, Hello
from cbom.net.sshwire import MAX_NAMES, HostKey, KexInit, SshWireError

SOURCE = "ssh"
MAX_HOST_KEY_CONNECTIONS = 8
PAUSE_S = 0.5
MAX_ADDRESSES = 3

HYBRID_KEX = frozenset({
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
})

# RFC 9142 table 12 (fixed names) and OpenSSH, plus common vendor DH variants.
CLASSIC_KEX = frozenset({
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "curve448-sha512",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "ecmqv-sha2",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group17-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha224@ssh.com",
    "diffie-hellman-group14-sha256@ssh.com",
    "diffie-hellman-group15-sha256@ssh.com",
    "diffie-hellman-group15-sha384@ssh.com",
    "diffie-hellman-group16-sha384@ssh.com",
    "diffie-hellman-group16-sha512@ssh.com",
    "diffie-hellman-group18-sha512@ssh.com",
    "diffie-hellman-group-exchange-sha224@ssh.com",
    "diffie-hellman-group-exchange-sha256@ssh.com",
    "diffie-hellman-group-exchange-sha384@ssh.com",
    "diffie-hellman-group-exchange-sha512@ssh.com",
    "rsa1024-sha1",
    "rsa2048-sha256",
})

# Families whose names end with a mechanism OID (gss-*) or a curve OID (ecdh-sha2-*): all classic.
_CLASSIC_PREFIXES = (
    "ecdh-sha2-",
    "gss-group1-sha1-",
    "gss-group14-sha1-",
    "gss-gex-sha1-",
    "gss-group14-sha256-",
    "gss-group15-sha512-",
    "gss-group16-sha512-",
    "gss-group17-sha512-",
    "gss-group18-sha512-",
    "gss-nistp256-sha256-",
    "gss-nistp384-sha384-",
    "gss-nistp521-sha512-",
    "gss-curve25519-sha256-",
    "gss-curve448-sha512-",
)

# Not key exchange methods: signals for extension negotiation and strict KEX (RFC 8308, OpenSSH).
PSEUDO_KEX = frozenset({
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
    "kex-strict-s",
    "kex-strict-c",
})
_PSEUDO_PREFIXES = ("ext-info-", "kex-strict-")

# RSA signature names over the same key: one connection gets the key for all of them.
_RSA_NAMES = frozenset({"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"})
_CERT_SUFFIX = "-cert-v01@openssh.com"
_RSA_CERT_NAMES = frozenset(name + _CERT_SUFFIX for name in _RSA_NAMES)

_LISTS = ("kex", "host_key", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c",
          "compression_c2s", "compression_s2c")
# (list, role, direction) for the lists that become SSH_ALGORITHM observations; compression does not.
_ROLES = (("kex", "kex", None), ("host_key", "host-key", None),
          ("ciphers_c2s", "cipher", "c2s"), ("ciphers_s2c", "cipher", "s2c"),
          ("macs_c2s", "mac", "c2s"), ("macs_s2c", "mac", "s2c"))

_NO_COMMON_KEX = "no common key exchange method"


def is_pseudo_kex(name: str) -> bool:
    return name in PSEUDO_KEX or name.startswith(_PSEUDO_PREFIXES)


def kex_pqc(name: str) -> str:
    """`hybrid`, `none` (classic only) or `unknown` for a key exchange method name."""
    if name in HYBRID_KEX:
        return "hybrid"
    if name in CLASSIC_KEX or name.startswith(_CLASSIC_PREFIXES):
        return "none"
    return "unknown"


def key_format(name: str) -> str:
    """The key blob type a host-key algorithm name returns; names with the same format share a key."""
    if name in _RSA_NAMES:
        return "ssh-rsa"
    if name in _RSA_CERT_NAMES:
        return "ssh-rsa" + _CERT_SUFFIX
    return name


class SshTransport(Protocol):
    def hello(self, address: str, port: int, timeout_s: float) -> Hello: ...

    def fetch_host_key(self, address: str, port: int, key_type: str, server_kex: Sequence[str],
                       timeout_s: float) -> tuple[HostKey, str]: ...


class _Connections:
    """Every connection attempt of one target: the pause before all but the first, and the retries."""

    def __init__(self, sleep: Callable[[float], None], pause_s: float, retries: int) -> None:
        self._sleep = sleep
        self._pause_s = pause_s
        self._retries = retries
        self._attempts = 0

    def attempt(self, connect: Callable[[], object]):
        """Retried only when the TCP connection was never established (`ConnectFailed`)."""
        for tries_left in range(self._retries, -1, -1):
            if self._attempts:
                self._sleep(self._pause_s)
            self._attempts += 1
            try:
                return connect()
            except ConnectFailed:
                if not tries_left:
                    raise


def _server_observation(target: Target, address: str, hello: Hello, observed_at: datetime) -> Observation:
    b = hello.banner
    attributes = {"endpoint": f"{target.host}:{target.port}", "address": address, "banner": b.raw,
                  "protocol_version": b.protocol_version, "software": b.software, "comments": b.comments,
                  "pre_banner_lines": b.skipped_lines}
    k = hello.kexinit
    if k is not None and not _protocol_1_only(hello):
        attributes["kexinit"] = {name: list(getattr(k, name)) for name in _LISTS}
        attributes["first_kex_packet_follows"] = k.first_kex_packet_follows
        attributes["extensions"] = [name for name in k.kex if is_pseudo_kex(name)]
        if k.truncated:
            # Read by the report as a gap of the algorithm and host-key controls, not of the version.
            attributes["truncated_lists"] = list(k.truncated)
            attributes["gaps"] = [f"kexinit: {name} list truncated at {MAX_NAMES} names" for name in k.truncated]
    return Observation(kind=AssetKind.SSH_SERVER, key=f"ssh-server:{target.host}:{target.port}",
                       target=target.uri, source=SOURCE, method=Method.DETECTED, observed_at=observed_at,
                       attributes=attributes)


def _protocol_1_only(hello: Hello) -> bool:
    version = hello.banner.protocol_version
    return version.startswith("1.") and version != "1.99"


def algorithm_observations(target: Target, kexinit: KexInit, observed_at: datetime) -> list[Observation]:
    """One observation per distinct algorithm name, roles and directions merged, in the server's order."""
    seen: dict[str, tuple[set[str], set[str]]] = {}
    for list_name, role, direction in _ROLES:
        for name in getattr(kexinit, list_name):
            if role == "kex" and is_pseudo_kex(name):
                continue
            roles, directions = seen.setdefault(name, (set(), set()))
            roles.add(role)
            if direction:
                directions.add(direction)
    observations = []
    for name, (roles, directions) in seen.items():
        attributes: dict = {"name": name, "roles": sorted(roles)}
        if directions:
            attributes["directions"] = sorted(directions)
        if "kex" in roles:
            attributes["pqc"] = kex_pqc(name)
        observations.append(Observation(
            kind=AssetKind.SSH_ALGORITHM, key=f"ssh-alg:{target.host}:{target.port}:{name}",
            target=target.uri, source=SOURCE, method=Method.DETECTED, observed_at=observed_at,
            attributes=attributes))
    return observations


def _host_key_observation(target: Target, announced: Sequence[str], key: HostKey, kex_used: str,
                          observed_at: datetime) -> Observation:
    attributes: dict = {"type": announced[0], "announced": list(announced), "algorithm": key.algorithm}
    if key.size is not None and key.curve is None:
        attributes["size"] = key.size
    if key.curve is not None:
        attributes["curve"] = key.curve
    attributes["fingerprint_sha256"] = key.fingerprint_sha256
    if key.certificate is not None:
        attributes["certificate"] = key.certificate
    attributes["kex_used"] = kex_used
    return Observation(kind=AssetKind.SSH_HOST_KEY, key=f"ssh-hostkey:{target.host}:{target.port}:{announced[0]}",
                       target=target.uri, source=SOURCE, method=Method.DETECTED, observed_at=observed_at,
                       attributes=attributes)


def _formats(host_keys: Sequence[str]) -> list[list[str]]:
    """Announced names grouped by key format, formats and names in the server's order."""
    groups: dict[str, list[str]] = {}
    for name in host_keys:
        names = groups.setdefault(key_format(name), [])
        if name not in names:
            names.append(name)
    return list(groups.values())


class SshCollector:
    name = SOURCE
    kinds = {"ssh": True}

    def __init__(self, transport: SshTransport | ModuleType = sshclient,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._transport = transport
        self._sleep = sleep

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        try:
            # The only lookup: nothing else may be contacted.
            addresses = resolve_absolute(target.host, allow_private=ctx.settings.allow_private)
        except NameResolutionError as exc:
            return [self._service_gap(target, exc.cause, ctx)]
        settings = ctx.settings
        timeout_s = settings.network_timeout_s
        connections = _Connections(self._sleep, min(PAUSE_S, settings.interval_s), settings.network_max_retries)

        failures: dict[str, list[str]] = {}
        tried = 0
        for address in addresses[:MAX_ADDRESSES]:
            tried += 1
            with ctx.exclusive(address):
                try:
                    hello = connections.attempt(lambda: self._transport.hello(address, target.port, timeout_s))
                except ConnectFailed as exc:
                    failures.setdefault(str(exc) or "connection failed", []).append(address)
                    continue
                except SshWireError as exc:  # the server answered: no other address
                    return [self._service_gap(target, exc.reason, ctx)]
                return self._inventory(target, address, hello, connections, ctx)
        reasons = [f"{cause} (tried {', '.join(tried_at)})" for cause, tried_at in failures.items()]
        reason = "ssh connection failed: " + "; ".join(reasons)
        if len(addresses) > tried:
            reason += f"; other addresses not tried: {len(addresses) - tried}"
        return [self._service_gap(target, reason, ctx)]

    def _service_gap(self, target: Target, reason: str, ctx: CollectorContext) -> Observation:
        return undetermined(AssetKind.SERVICE, f"service:{target.uri}", target.uri, SOURCE, reason, ctx.now())

    def _inventory(self, target: Target, address: str, hello: Hello, connections: _Connections,
                   ctx: CollectorContext) -> list[Observation]:
        observations = [_server_observation(target, address, hello, ctx.now())]
        endpoint = f"{target.host}:{target.port}"
        if _protocol_1_only(hello) or hello.kexinit is None:
            reason = ("SSH protocol 1 only: not inventoried" if _protocol_1_only(hello)
                      else f"key exchange init not read: {hello.kexinit_error}")
            for kind, key in ((AssetKind.SSH_ALGORITHM, f"ssh-alg:{endpoint}:unknown"),
                              (AssetKind.SSH_HOST_KEY, f"ssh-hostkey:{endpoint}:unknown")):
                observations.append(undetermined(kind, key, target.uri, SOURCE, reason, ctx.now()))
            return observations
        kexinit = hello.kexinit
        observations.extend(algorithm_observations(target, kexinit, ctx.now()))
        observations.extend(self._host_keys(target, address, kexinit, connections, ctx))
        return observations

    def _host_keys(self, target: Target, address: str, kexinit: KexInit, connections: _Connections,
                   ctx: CollectorContext) -> list[Observation]:
        timeout_s = ctx.settings.network_timeout_s
        observations = []
        stop_reason: str | None = None
        for index, announced in enumerate(_formats(kexinit.host_key)):
            key_id = f"ssh-hostkey:{target.host}:{target.port}:{announced[0]}"

            def gap(cause: str, detail: str | None = None) -> Observation:
                return undetermined(AssetKind.SSH_HOST_KEY, key_id, target.uri, SOURCE,
                                    f"host key not retrieved: {cause}", ctx.now(), detail=detail)

            if stop_reason is None and index >= MAX_HOST_KEY_CONNECTIONS:
                stop_reason = f"connection limit of {MAX_HOST_KEY_CONNECTIONS} reached"
            if stop_reason is not None:
                observations.append(gap(stop_reason))
                continue
            try:
                key, kex_used = connections.attempt(lambda: self._transport.fetch_host_key(
                    address, target.port, announced[0], kexinit.kex, timeout_s))
            except ConnectFailed as exc:
                observations.append(gap("connection failed", str(exc) or None))
                continue
            except SshWireError as exc:
                if exc.reason == _NO_COMMON_KEX:  # the same server lists: every other format fails alike
                    stop_reason = _NO_COMMON_KEX
                observations.append(gap(exc.reason))
                continue
            if key.type != key_format(announced[0]):
                observations.append(gap(f"server sent a {key.type} key"))
                continue
            observations.append(_host_key_observation(target, announced, key, kex_used, ctx.now()))
        return observations
