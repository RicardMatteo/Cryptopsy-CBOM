"""The only place where a name becomes the address an active connection goes to."""
import ipaddress
import socket

from cbom.core.scope import is_valid_host, normalize_host


class NameResolutionError(OSError):
    @property
    def cause(self) -> str:
        """The whole sentence a gap records."""
        return f"DNS resolution failed: {self}"


class NonPublicAddressError(NameResolutionError):
    @property
    def cause(self) -> str:
        return f"non-public address refused: {self}"


def is_public(address: str) -> bool:
    """False for private, loopback, link-local, shared, reserved and multicast addresses."""
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def resolve_absolute(host: str, *, allow_private: bool = False) -> tuple[str, ...]:
    """Addresses of exactly `host`, IPv4 first.

    Whoever controls a DNS record chooses where its name leads. Unless `allow_private`, addresses that are not
    public are dropped, and a name that has no other is refused: it would be a host of the network the scan
    runs from. `localhost` and a literal address were written as such by the user, and are taken as they are.

    The system resolver is only ever given the absolute name (trailing dot). With a relative one it
    also tries the `search` domains of resolv.conf, and an approved but dead name could then lead to
    a host nobody approved. Callers must connect to a returned address, never to the name.
    """
    name = normalize_host(host)
    if name == "localhost":  # glibc does not find "localhost." in /etc/hosts; always loopback (RFC 6761)
        return "127.0.0.1", "::1"
    try:
        return (str(ipaddress.ip_address(name)),)
    except ValueError:
        pass
    if not is_valid_host(name):
        raise NameResolutionError(f"{host!r}: invalid host name")
    try:
        answers = socket.getaddrinfo(f"{name}.", None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise NameResolutionError(f"{name}: {getattr(exc, 'strerror', None) or exc}") from exc
    answers.sort(key=lambda answer: answer[0] != socket.AF_INET)  # stable: the system's order is kept
    addresses = tuple(dict.fromkeys(answer[4][0] for answer in answers))
    if not addresses:
        raise NameResolutionError(f"{name}: no address")
    allowed = addresses if allow_private else tuple(filter(is_public, addresses))
    if not allowed:
        raise NonPublicAddressError(f"{name}: {', '.join(addresses)}")
    return allowed
