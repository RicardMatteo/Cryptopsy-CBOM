"""Direct TLS endpoint inventory using sslyze."""
import time
import warnings
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from traceback import TracebackException

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509 import Certificate, DNSName, DuplicateExtension, UnsupportedGeneralNameType
from nassl.base_ssl_client import ClientCertificateRequested
from nassl.ephemeral_key_info import DhEphemeralKeyInfo, OpenSslGroupTypeEnum
from nassl.errors import OpenSSLError
from nassl.tls_version_enum import TlsVersionEnum
from sslyze import (ProtocolWithOpportunisticTlsEnum, Scanner, ServerNetworkConfiguration,
                    ServerNetworkLocation, ServerScanRequest)
from sslyze.connection_helpers.tls_connection import OpenSslVersionEnum
from sslyze.errors import (
    ConnectionToServerFailed, ConnectionToServerTimedOut, ServerRejectedConnection,
    ServerRejectedOpportunisticTlsNegotiation, ServerRejectedTlsHandshake,
    ServerTlsConfigurationNotSupported, TlsHandshakeTimedOut)
from sslyze.plugins.scan_commands import ScanCommand
from sslyze.scanner.models import ServerConnectivityStatusEnum, ServerScanResult, ServerScanStatusEnum
from sslyze.scanner.scan_command_attempt import ScanCommandAttemptStatusEnum
from sslyze.server_connectivity import ServerConnectivityInfo

from cbom.collectors.x509 import (
    UnsupportedPublicKeyError, certificate_observation, is_self_signed, matches_host, san_dns)
from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.pacing import ScanSettings
from cbom.core.scope import Target
from cbom.net.resolve import NameResolutionError, resolve_absolute

SOURCE = "tls.sslyze"

VERSION_COMMANDS: dict[ScanCommand, str] = {
    ScanCommand.SSL_2_0_CIPHER_SUITES: "SSLv2",
    ScanCommand.SSL_3_0_CIPHER_SUITES: "SSLv3",
    ScanCommand.TLS_1_0_CIPHER_SUITES: "TLSv1.0",
    ScanCommand.TLS_1_1_CIPHER_SUITES: "TLSv1.1",
    ScanCommand.TLS_1_2_CIPHER_SUITES: "TLSv1.2",
    ScanCommand.TLS_1_3_CIPHER_SUITES: "TLSv1.3",
}

STARTTLS: dict[str, ProtocolWithOpportunisticTlsEnum | None] = {
    "tls": None, "smtp": ProtocolWithOpportunisticTlsEnum.SMTP,
    "imap": ProtocolWithOpportunisticTlsEnum.IMAP}
_STARTTLS_NAMES = {ProtocolWithOpportunisticTlsEnum.SMTP: "smtp",
                   ProtocolWithOpportunisticTlsEnum.IMAP: "imap"}

GROUP_TYPES: dict[OpenSslGroupTypeEnum, tuple[str, str]] = {
    OpenSslGroupTypeEnum.ELLIPTIC_CURVE: ("elliptic-curve", "none"),
    OpenSslGroupTypeEnum.FINITE_FIELD_DH: ("finite-field-dh", "none"),
    OpenSslGroupTypeEnum.POST_QUANTUM: ("post-quantum", "pure"),
    OpenSslGroupTypeEnum.POST_QUANTUM_HYBRID: ("post-quantum-hybrid", "hybrid"),
}


# What is lost when the time limit of a target is reached is at the end: old versions, usually refused.
_SCAN_ORDER = (ScanCommand.CERTIFICATE_INFO, ScanCommand.TLS_1_3_CIPHER_SUITES, ScanCommand.SUPPORTED_GROUPS,
               ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.TLS_1_1_CIPHER_SUITES,
               ScanCommand.TLS_1_0_CIPHER_SUITES, ScanCommand.SSL_3_0_CIPHER_SUITES,
               ScanCommand.SSL_2_0_CIPHER_SUITES)


class TimeLimitReached(ConnectionToServerFailed):
    """No connection was attempted. The parent matters: the scanner waits forever for a connectivity test that ends
    with anything else, and takes a failed or unanswered handshake for a refusal."""


class _TimedConfiguration(ServerNetworkConfiguration):
    """The scanner cannot be stopped, but it reads `network_timeout` before each connection: past the deadline,
    that read fails, and with it every test left."""

    def limit(self, location: ServerNetworkLocation, clock: Callable[[], float], deadline: float) -> None:
        self.__dict__.update(_location=location, _clock=clock, _deadline=deadline)

    @property
    def network_timeout(self) -> int:
        if self._clock() >= self._deadline:
            raise TimeLimitReached(self._location, self, _TIME_LIMIT)
        return self.__dict__["network_timeout"]

    @network_timeout.setter
    def network_timeout(self, value: int) -> None:  # the generated __init__ goes through here
        self.__dict__["network_timeout"] = value


# What cryptography raises on a certificate it cannot read; the last two are not ValueErrors.
UNREADABLE_CERTIFICATE = (ValueError, UnsupportedAlgorithm, DuplicateExtension, UnsupportedGeneralNameType)


def _qualified(cls: type[Exception]) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


_TIME_LIMIT = "time limit of the target reached"

# Exact exception type, as a traceback prints it -> what a reader needs to know.
CONNECTIVITY_REASONS: dict[str, str] = {_qualified(cls): reason for cls, reason in {
    ServerTlsConfigurationNotSupported: "no TLS version or cipher suite accepted by the server",
    ConnectionToServerTimedOut: "connection timed out",
    ServerRejectedConnection: "connection refused or reset by the server",
    ServerRejectedOpportunisticTlsNegotiation: "STARTTLS rejected by the server",
    TlsHandshakeTimedOut: "TLS handshake timed out",
    ServerRejectedTlsHandshake: "TLS handshake rejected by the server",
    ConnectionToServerFailed: "connection failed",
    TimeLimitReached: _TIME_LIMIT,
}.items()}

_SSL2_ONLY = "the server only supports SSL 2.0"
_NO_STARTTLS = "STARTTLS not offered by the server"

# Same exception type, different finding: only the scanner's message tells them apart.
_REASONS_BY_MESSAGE = (
    (_qualified(ServerTlsConfigurationNotSupported), "Server only supports SSL 2.0",
     _SSL2_ONLY),
    # Explicit for SMTP only (EHLO answer without the keyword); for IMAP a refusal has several possible causes.
    (_qualified(ServerRejectedOpportunisticTlsNegotiation), "Server does not support STARTTLS with SMTP",
     _NO_STARTTLS),
    (_qualified(ServerRejectedOpportunisticTlsNegotiation), "Unexpected error while performing",
     "STARTTLS negotiation failed"),
)


# The only failures after which another address of the same name is tried: no answer to the connection.
_NOT_CONNECTED = {_qualified(cls) for cls in (
    ConnectionToServerTimedOut, ServerRejectedConnection, ConnectionToServerFailed)}
MAX_ADDRESSES = 3


def _connectivity_reason(raw: str) -> str:
    error_type, sep, message = raw.partition(": ")
    for known_type, fragment, reason in _REASONS_BY_MESSAGE:
        if error_type == known_type and fragment in message:
            return reason
    return CONNECTIVITY_REASONS.get(error_type) or f"{error_type.rpartition('.')[2]}{sep}{message}"


def _raw_error(trace: TracebackException | None) -> str | None:
    """Exception type and message. Not the stack: it shows paths of the machine running the scan."""
    return "".join(trace.format_exception_only()).strip() if trace else None


def connectivity_gap(failures: Sequence[tuple[str, TracebackException | None]], target: Target,
                     observed_at: datetime, *, untried: int = 0) -> Observation:
    """The service could not be inventoried at any of the addresses tried, given with their errors."""
    tried: dict[str, list[str]] = {}
    details = []
    for address, trace in failures:
        raw = _raw_error(trace)
        tried.setdefault("no TLS connectivity" if raw is None else _connectivity_reason(raw), []).append(address)
        if raw is not None:
            details.append(raw if len(failures) == 1 else f"{address}: {raw}")
    reasons = [f"{reason} (tried {', '.join(addresses)})" for reason, addresses in tried.items()]
    if untried:
        reasons.append(f"other addresses not tried: {untried}")
    return undetermined(AssetKind.SERVICE, f"service:{target.uri}", target.uri, SOURCE,
                        f"connectivity error: {'; '.join(reasons)}", observed_at, detail="; ".join(details) or None)


def observed_without_tls(failure: tuple[str, TracebackException | None], target: Target,
                         observed_at: datetime) -> list[Observation]:
    """What a server that could not be inventoried showed all the same: SSL 2.0 alone, or no STARTTLS."""
    address, trace = failure
    reason = _connectivity_reason(_raw_error(trace) or "")
    endpoint = f"{target.host}:{target.port}"
    if reason == _SSL2_ONLY:
        kind, key = AssetKind.PROTOCOL, f"protocol:{target.uri}:SSLv2"
        attributes = {"endpoint": endpoint, "version": "SSLv2", "address": address,
                      "starttls": _STARTTLS_NAMES.get(STARTTLS[target.kind])}
    elif reason == _NO_STARTTLS:
        kind, key = AssetKind.STARTTLS, f"starttls:{target.uri}"
        attributes = {"endpoint": endpoint, "present": False, "address": address}
    else:
        return []
    return [Observation(kind=kind, key=key, target=target.uri, source=SOURCE, method=Method.DETECTED,
                        observed_at=observed_at, attributes=attributes)]


def _has_tls(result: ServerScanResult) -> bool:
    return (result.connectivity_status is not ServerConnectivityStatusEnum.ERROR
            and result.scan_status is ServerScanStatusEnum.COMPLETED and result.scan_result is not None)


def _never_connected(result: ServerScanResult) -> bool:
    raw = _raw_error(result.connectivity_error_trace)
    return raw is not None and raw.partition(": ")[0] in _NOT_CONNECTED


def _command_error(attempt) -> str:
    return attempt.error_reason.value if attempt.error_reason else "unknown"


def _out_of_time(attempt) -> bool:
    raw = _raw_error(attempt.error_trace)
    return raw is not None and raw.partition(": ")[0] == _qualified(TimeLimitReached)


def _command_failure(attempt) -> str:
    return _TIME_LIMIT if _out_of_time(attempt) else f"scan command error: {_command_error(attempt)}"


def group_observations(attempt, target: Target, observed_at: datetime) -> list[Observation]:
    if attempt.status is ScanCommandAttemptStatusEnum.ERROR:
        return [undetermined(AssetKind.TLS_GROUP, f"tls-group:unknown:{target.uri}", target.uri, SOURCE,
                             _command_failure(attempt), observed_at)]
    if attempt.status is not ScanCommandAttemptStatusEnum.COMPLETED:
        return []
    result = attempt.result
    groups = [*(result.supported_elliptic_curve_groups or []), *result.supported_finite_field_dh_groups,
              *(result.supported_post_quantum_groups or [])]
    observations = []
    for group in groups:
        group_type, pqc = GROUP_TYPES[group.get_type()]
        observations.append(Observation(
            kind=AssetKind.TLS_GROUP, key=f"tls-group:{group.value}", target=target.uri, source=SOURCE,
            method=Method.DETECTED, observed_at=observed_at,
            attributes={"group": group.value, "group_type": group_type, "pqc": pqc}))
    return observations


def _unsettled_pq_group(result: ServerScanResult) -> str | None:
    """A post-quantum group the server did not clearly refuse, when the scanner says it refused them all.

    The scanner counts a group left without answer as refused, and keeps no trace of it: each one is asked again,
    up to the first that is not refused."""
    groups = result.scan_result.supported_groups
    if groups.status is not ScanCommandAttemptStatusEnum.COMPLETED or groups.result.supported_post_quantum_groups:
        return None
    server = ServerConnectivityInfo(result.server_location, result.network_configuration, result.connectivity_result)
    for group in groups.result.rejected_post_quantum_groups or ():
        connection = server.get_preconfigured_tls_connection(
            override_tls_version=TlsVersionEnum.TLS_1_3, openssl_version=OpenSslVersionEnum.OPENSSL_4_0_0)
        connection.ssl_client.set_groups_list([group])
        try:
            connection.connect()
        except (ServerRejectedTlsHandshake, ServerTlsConfigurationNotSupported):
            continue
        except (ConnectionToServerFailed, ClientCertificateRequested, OpenSSLError, OSError):
            pass
        finally:
            connection.close()
        return group.value
    return None


# What the verifier answers when no path leads to a root of the store. Any other failure (a missing extension,
# a constraint) stops it before that, and does not prove that the authority is unknown.
_NO_PATH = ("all candidates exhausted with no interior errors", "chain construction exceeds max depth")


def chain_trust(deployment) -> tuple[str | None, str | None]:
    """("trusted", "self-signed" or "untrusted", None), or (None, why the validation proves nothing).

    The scanner validates authority, name and dates at once and reports the first failure. Names and expiry have
    their own checks, so the chain is validated again for a name of the certificate, while it was valid."""
    leaf = deployment.received_certificate_chain[0]
    if any(r.was_validation_successful for r in deployment.path_validation_results):
        return "trusted", None
    if is_self_signed(leaf):
        return "self-signed", None
    name = next(iter(san_dns(leaf)), "name.invalid").replace("*", "x", 1)
    when = min(datetime.now(UTC), leaf.not_valid_after_utc)
    errors = []
    for result in deployment.path_validation_results:
        try:
            again = result.trust_store.verify_certificate_chain(
                deployment.received_certificate_chain_as_pem, DNSName(name), when)
        except ValueError as exc:  # a name the verifier does not accept
            return None, str(exc)
        if again.was_validation_successful:
            return "trusted", None
        errors.append(again.validation_error.partition(" (encountered processing")[0])
    unexplained = [e for e in errors if not e.endswith(_NO_PATH)]
    if errors and not unexplained:
        return "untrusted", None
    return None, unexplained[0] if unexplained else "no trust store"


def certificate_observations(chains: Sequence[Sequence[Certificate]], target: Target, observed_at: datetime, *,
                             others_unchecked: bool = False,
                             trust: Mapping[Certificate, tuple[str | None, str | None]] = {}) -> list[Observation]:
    """One observation per distinct certificate of the endpoint, which may serve several chains (RSA and
    ECDSA); an unreadable one is a gap of its own and hides nothing else. The scanner can ask for the
    second chain in TLS 1.2 only: without it (`others_unchecked`), the leaf says so. `trust` gives the
    `chain_trust` of each leaf."""
    unchecked = f"cert: other certificates of {target.host}:{target.port} not checked (TLS 1.2 not accepted)"
    positions: dict[Certificate, str] = {}
    for chain in chains:
        for index, cert in enumerate(chain):
            if index == 0:
                positions[cert] = "leaf"
            else:
                positions.setdefault(cert, "intermediate")
    observations = []
    for cert, position in positions.items():
        try:
            observation = certificate_observation(
                cert, target=target.uri, source=SOURCE, position=position, observed_at=observed_at)
            if position == "leaf":
                observation.attributes["host_match"] = matches_host(cert, target.host)
                gaps = [unchecked] if others_unchecked else []
                verdict, doubt = trust.get(cert, (None, None))
                if verdict:
                    observation.attributes["trust"] = verdict
                elif doubt:
                    gaps.append(f"cert:trust: chain validation inconclusive: {doubt}")
                if gaps:
                    observation.attributes["gaps"] = gaps
            observations.append(observation)
        except UNREADABLE_CERTIFICATE as exc:
            reason = (f"unsupported public key type {exc.key_type} ({position} certificate)"
                      if isinstance(exc, UnsupportedPublicKeyError)
                      else f"unreadable {position} certificate: {exc}")
            if others_unchecked and position == "leaf":
                reason = f"{reason}; {unchecked}"
            fingerprint = cert.fingerprint(SHA256()).hex()[:16]
            observations.append(undetermined(
                AssetKind.CERTIFICATE, f"cert:unknown:{target.host}:{target.port}:{fingerprint}",
                target.uri, SOURCE, reason, observed_at))
    return observations


def _handshake_timeouts(attempt) -> int:
    """Cipher suites the scanner counts as rejected although the server never answered the handshake."""
    return sum("timed out" in suite.error_message for suite in attempt.result.rejected_cipher_suites)


def _timed_out(count: int) -> str:
    return f"TLS handshake timed out for {count} cipher suites"


# Suites whose DH parameters are chosen by the server; the other TLS_DH_ suites use the key of the certificate.
_EPHEMERAL_DH = ("TLS_DHE_", "TLS_DH_anon_")


def _suite(accepted) -> dict:
    """`dh_size` is there for ephemeral DH only: None when the scanner refused the parameters as too short, the one
    case where it reports such a suite as accepted without its key."""
    suite = {"name": accepted.cipher_suite.name, "openssl_name": accepted.cipher_suite.openssl_name}
    if isinstance(accepted.ephemeral_key, DhEphemeralKeyInfo):
        suite["dh_size"] = accepted.ephemeral_key.size
    elif accepted.ephemeral_key is None and suite["name"].startswith(_EPHEMERAL_DH):
        suite["dh_size"] = None
    return suite


def _others_unchecked(scan) -> bool:
    """TLS 1.3 accepted and TLS 1.2 refused; a TLS 1.2 check that failed is a gap of its own."""
    tls12, tls13 = (getattr(scan, command.value) for command in (
        ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.TLS_1_3_CIPHER_SUITES))
    return (all(a.status is ScanCommandAttemptStatusEnum.COMPLETED for a in (tls12, tls13))
            and bool(tls13.result.accepted_cipher_suites) and not tls12.result.accepted_cipher_suites
            and not _handshake_timeouts(tls12))


def observations_from_result(result: ServerScanResult, target: Target, address: str, observed_at: datetime, *,
                             unsettled_pq: str | None = None) -> list[Observation]:
    endpoint = f"{target.host}:{target.port}"
    scan = result.scan_result
    observations: list[Observation] = []

    info = scan.certificate_info
    if info.status is ScanCommandAttemptStatusEnum.ERROR and _out_of_time(info):
        observations.append(undetermined(
            AssetKind.CERTIFICATE, f"cert:unknown:{endpoint}", target.uri, SOURCE, _TIME_LIMIT, observed_at))
    elif info.status is ScanCommandAttemptStatusEnum.ERROR:
        detail = ": ".join(filter(None, (_command_error(info), _raw_error(info.error_trace))))
        observations.append(undetermined(
            AssetKind.CERTIFICATE, f"cert:unknown:{endpoint}", target.uri, SOURCE,
            "certificate could not be read by the scanner", observed_at, detail=detail))
    elif info.status is ScanCommandAttemptStatusEnum.COMPLETED:
        chains = [d.received_certificate_chain for d in info.result.certificate_deployments]
        trust = {d.received_certificate_chain[0]: chain_trust(d) for d in info.result.certificate_deployments}
        observations.extend(certificate_observations(chains, target, observed_at,
                                                     others_unchecked=_others_unchecked(scan), trust=trust))

    starttls = _STARTTLS_NAMES.get(result.network_configuration.tls_opportunistic_encryption)
    for command, version in VERSION_COMMANDS.items():
        attempt = getattr(scan, command.value)
        if attempt.status is ScanCommandAttemptStatusEnum.ERROR:
            observations.append(undetermined(
                AssetKind.PROTOCOL, f"protocol:{target.uri}:{version}", target.uri, SOURCE,
                _command_failure(attempt), observed_at))
            continue
        if attempt.status is not ScanCommandAttemptStatusEnum.COMPLETED:
            continue
        accepted, timeouts = attempt.result.accepted_cipher_suites, _handshake_timeouts(attempt)
        if not accepted:
            if timeouts:  # no answer is not a refusal
                observations.append(undetermined(
                    AssetKind.PROTOCOL, f"protocol:{target.uri}:{version}", target.uri, SOURCE,
                    _timed_out(timeouts), observed_at))
            continue
        attributes = {"endpoint": endpoint, "version": version, "cipher_suites": [_suite(a) for a in accepted],
                      "starttls": starttls}
        if timeouts:
            attributes["gaps"] = [f"tls:cipher_suites: {_timed_out(timeouts)}"]
        observations.append(Observation(
            kind=AssetKind.PROTOCOL, key=f"protocol:{target.uri}:{version}",
            target=target.uri, source=SOURCE, method=Method.DETECTED, observed_at=observed_at,
            attributes=attributes))
    for observation in observations:
        if observation.kind is AssetKind.PROTOCOL:  # the only kind that belongs to a single endpoint
            observation.attributes["address"] = address
    observations.extend(group_observations(scan.supported_groups, target, observed_at))
    tls13 = getattr(scan, ScanCommand.TLS_1_3_CIPHER_SUITES.value)
    if (all(a.status is ScanCommandAttemptStatusEnum.COMPLETED for a in (tls13, scan.supported_groups))
            and not tls13.result.accepted_cipher_suites and _handshake_timeouts(tls13)):
        # The scanner then tests the groups of TLS 1.2 only, which has no post-quantum one.
        observations.append(undetermined(
            AssetKind.TLS_GROUP, f"tls-group:unknown:{target.uri}", target.uri, SOURCE,
            "TLS 1.3 handshake timed out: its key exchange groups are unknown", observed_at))
    elif unsettled_pq is not None:
        observations.append(undetermined(
            AssetKind.TLS_GROUP, f"tls-group:unknown:{target.uri}", target.uri, SOURCE,
            f"no clear answer to post-quantum key exchange: {unsettled_pq}", observed_at))
    return observations


class TlsCollector:
    name = SOURCE
    kinds = {"tls": True, "smtp": True, "imap": True}

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        # The bundled trust stores hold certificates with a non-positive serial number; the warning is harmless
        # noise for an inventory. Nothing else is silenced. Set once: warnings.catch_warnings is not for threads.
        warnings.filterwarnings(
            "ignore", message="Parsed a serial number which wasn't positive",
            category=CryptographyDeprecationWarning,
            module=r"sslyze\.plugins\.certificate_info\.trust_stores\.trust_store")

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        try:
            # The only lookup: nothing else may be contacted.
            addresses = resolve_absolute(target.host, allow_private=ctx.settings.allow_private)
        except NameResolutionError as exc:
            return [undetermined(AssetKind.SERVICE, f"service:{target.uri}", target.uri, SOURCE,
                                 exc.cause, ctx.now())]
        remaining = ctx.settings.target_timeout_s
        failures = []
        for address in addresses[:MAX_ADDRESSES]:
            if failures and remaining <= 0:
                break
            with ctx.exclusive(address):  # waiting for the address does not count
                started = self._clock()
                result = self._scan(target, address, ctx.settings, started + remaining)
                unsettled_pq = _unsettled_pq_group(result) if _has_tls(result) else None
                remaining -= self._clock() - started
            if _has_tls(result):
                return observations_from_result(result, target, address, ctx.now(), unsettled_pq=unsettled_pq)
            failures.append((address, result.connectivity_error_trace))
            if not _never_connected(result):
                break
        return [connectivity_gap(failures, target, ctx.now(), untried=len(addresses) - len(failures)),
                *observed_without_tls(failures[-1], target, ctx.now())]

    def _scan(self, target: Target, address: str, settings: ScanSettings, deadline: float) -> ServerScanResult:
        # Given an address, the scanner never resolves the name: every connection goes to that address.
        location = ServerNetworkLocation(target.host, target.port, ip_address=address)
        configuration = _TimedConfiguration(
            tls_server_name_indication=target.host,
            tls_opportunistic_encryption=STARTTLS[target.kind],
            network_timeout=settings.network_timeout_s,
            # The scanner counts attempts. One connection lost costs it the whole TLS version under test.
            network_max_retries=settings.network_max_retries + 1)
        configuration.limit(location, self._clock, deadline)
        request = ServerScanRequest(server_location=location, network_configuration=configuration,
                                    scan_commands=_SCAN_ORDER)
        scanner = Scanner(per_server_concurrent_connections_limit=1, concurrent_server_scans_limit=1)
        scanner.queue_scans([request])
        (result,) = scanner.get_results()
        return result
