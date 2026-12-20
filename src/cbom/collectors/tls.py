"""Direct TLS endpoint inventory using sslyze."""
import warnings
from collections.abc import Sequence
from datetime import datetime
from traceback import TracebackException

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509 import Certificate, DuplicateExtension, UnsupportedGeneralNameType
from nassl.ephemeral_key_info import OpenSslGroupTypeEnum
from sslyze import (ProtocolWithOpportunisticTlsEnum, Scanner, ServerNetworkConfiguration,
                    ServerNetworkLocation, ServerScanRequest)
from sslyze.errors import (
    ConnectionToServerFailed, ConnectionToServerTimedOut, ServerRejectedConnection,
    ServerRejectedOpportunisticTlsNegotiation, ServerRejectedTlsHandshake,
    ServerTlsConfigurationNotSupported, TlsHandshakeTimedOut)
from sslyze.plugins.scan_commands import ScanCommand
from sslyze.scanner.models import ServerConnectivityStatusEnum, ServerScanResult, ServerScanStatusEnum
from sslyze.scanner.scan_command_attempt import ScanCommandAttemptStatusEnum

from cbom.collectors.x509 import UnsupportedPublicKeyError, certificate_observation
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


# What cryptography raises on a certificate it cannot read; the last two are not ValueErrors.
UNREADABLE_CERTIFICATE = (ValueError, UnsupportedAlgorithm, DuplicateExtension, UnsupportedGeneralNameType)


def _qualified(cls: type[Exception]) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


# Exact exception type, as a traceback prints it -> what a reader needs to know.
CONNECTIVITY_REASONS: dict[str, str] = {_qualified(cls): reason for cls, reason in {
    ServerTlsConfigurationNotSupported: "no TLS version or cipher suite accepted by the server",
    ConnectionToServerTimedOut: "connection timed out",
    ServerRejectedConnection: "connection refused or reset by the server",
    ServerRejectedOpportunisticTlsNegotiation: "STARTTLS rejected by the server",
    TlsHandshakeTimedOut: "TLS handshake timed out",
    ServerRejectedTlsHandshake: "TLS handshake rejected by the server",
    ConnectionToServerFailed: "connection failed",
}.items()}

# Same exception type, different finding: only the scanner's message tells them apart.
_REASONS_BY_MESSAGE = (
    (_qualified(ServerTlsConfigurationNotSupported), "Server only supports SSL 2.0",
     "the server only supports SSL 2.0"),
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


def _has_tls(result: ServerScanResult) -> bool:
    return (result.connectivity_status is not ServerConnectivityStatusEnum.ERROR
            and result.scan_status is ServerScanStatusEnum.COMPLETED and result.scan_result is not None)


def _never_connected(result: ServerScanResult) -> bool:
    raw = _raw_error(result.connectivity_error_trace)
    return raw is not None and raw.partition(": ")[0] in _NOT_CONNECTED


def _command_error(attempt) -> str:
    return attempt.error_reason.value if attempt.error_reason else "unknown"


def group_observations(attempt, target: Target, observed_at: datetime) -> list[Observation]:
    if attempt.status is ScanCommandAttemptStatusEnum.ERROR:
        return [undetermined(AssetKind.TLS_GROUP, f"tls-group:unknown:{target.uri}", target.uri, SOURCE,
                             f"scan command error: {_command_error(attempt)}", observed_at)]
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


def certificate_observations(chains: Sequence[Sequence[Certificate]], target: Target,
                             observed_at: datetime, *, others_unchecked: bool = False) -> list[Observation]:
    """One observation per distinct certificate of the endpoint, which may serve several chains (RSA and
    ECDSA); an unreadable one is a gap of its own and hides nothing else. The scanner can ask for the
    second chain in TLS 1.2 only: without it (`others_unchecked`), the leaf says so."""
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
            if others_unchecked and position == "leaf":
                observation.attributes["gaps"] = [unchecked]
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


def _others_unchecked(scan) -> bool:
    """TLS 1.3 accepted and TLS 1.2 refused; a TLS 1.2 check that failed is a gap of its own."""
    tls12, tls13 = (getattr(scan, command.value) for command in (
        ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.TLS_1_3_CIPHER_SUITES))
    return (all(a.status is ScanCommandAttemptStatusEnum.COMPLETED for a in (tls12, tls13))
            and bool(tls13.result.accepted_cipher_suites) and not tls12.result.accepted_cipher_suites)


def observations_from_result(result: ServerScanResult, target: Target, address: str,
                             observed_at: datetime) -> list[Observation]:
    endpoint = f"{target.host}:{target.port}"
    scan = result.scan_result
    observations: list[Observation] = []

    info = scan.certificate_info
    if info.status is ScanCommandAttemptStatusEnum.ERROR:
        detail = ": ".join(filter(None, (_command_error(info), _raw_error(info.error_trace))))
        observations.append(undetermined(
            AssetKind.CERTIFICATE, f"cert:unknown:{endpoint}", target.uri, SOURCE,
            "certificate could not be read by the scanner", observed_at, detail=detail))
    elif info.status is ScanCommandAttemptStatusEnum.COMPLETED:
        chains = [d.received_certificate_chain for d in info.result.certificate_deployments]
        observations.extend(certificate_observations(chains, target, observed_at,
                                                     others_unchecked=_others_unchecked(scan)))

    starttls = _STARTTLS_NAMES.get(result.network_configuration.tls_opportunistic_encryption)
    for command, version in VERSION_COMMANDS.items():
        attempt = getattr(scan, command.value)
        if attempt.status is ScanCommandAttemptStatusEnum.ERROR:
            observations.append(undetermined(
                AssetKind.PROTOCOL, f"protocol:{target.uri}:{version}", target.uri, SOURCE,
                f"scan command error: {_command_error(attempt)}", observed_at))
            continue
        if attempt.status is not ScanCommandAttemptStatusEnum.COMPLETED:
            continue
        accepted = attempt.result.accepted_cipher_suites
        if not accepted:
            continue
        observations.append(Observation(
            kind=AssetKind.PROTOCOL, key=f"protocol:{target.uri}:{version}",
            target=target.uri, source=SOURCE, method=Method.DETECTED, observed_at=observed_at,
            attributes={"endpoint": endpoint, "version": version,
                        "cipher_suites": [{"name": a.cipher_suite.name,
                                           "openssl_name": a.cipher_suite.openssl_name}
                                          for a in accepted],
                        "starttls": starttls}))
    for observation in observations:
        if observation.kind is AssetKind.PROTOCOL:  # the only kind that belongs to a single endpoint
            observation.attributes["address"] = address
    observations.extend(group_observations(scan.supported_groups, target, observed_at))
    return observations


class TlsCollector:
    name = SOURCE
    kinds = {"tls": True, "smtp": True, "imap": True}

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        try:
            addresses = resolve_absolute(target.host)  # the only lookup: nothing else may be contacted
        except NameResolutionError as exc:
            return [undetermined(AssetKind.SERVICE, f"service:{target.uri}", target.uri, SOURCE,
                                 f"DNS resolution failed: {exc}", ctx.now())]
        failures = []
        for address in addresses[:MAX_ADDRESSES]:
            result = self._scan(target, address, ctx.settings)
            if _has_tls(result):
                return observations_from_result(result, target, address, ctx.now())
            failures.append((address, result.connectivity_error_trace))
            if not _never_connected(result):
                break
        return [connectivity_gap(failures, target, ctx.now(), untried=len(addresses) - len(failures))]

    def _scan(self, target: Target, address: str, settings: ScanSettings) -> ServerScanResult:
        # Given an address, the scanner never resolves the name: every connection goes to that address.
        request = ServerScanRequest(
            server_location=ServerNetworkLocation(target.host, target.port, ip_address=address),
            network_configuration=ServerNetworkConfiguration(
                tls_server_name_indication=target.host,
                tls_opportunistic_encryption=STARTTLS[target.kind],
                network_timeout=settings.network_timeout_s,
                network_max_retries=settings.network_max_retries),
            scan_commands={ScanCommand.CERTIFICATE_INFO, ScanCommand.SUPPORTED_GROUPS, *VERSION_COMMANDS})
        with warnings.catch_warnings():
            # The bundled trust stores hold certificates with a non-positive serial number;
            # the warning is harmless noise for an inventory. Nothing else is silenced.
            warnings.filterwarnings(
                "ignore", message="Parsed a serial number which wasn't positive",
                category=CryptographyDeprecationWarning,
                module=r"sslyze\.plugins\.certificate_info\.trust_stores\.trust_store")
            scanner = Scanner(per_server_concurrent_connections_limit=1,
                              concurrent_server_scans_limit=1)
            scanner.queue_scans([request])
            (result,) = scanner.get_results()
        return result
