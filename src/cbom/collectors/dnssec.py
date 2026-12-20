"""DNSSEC: DNSKEY/DS of a declared domain, and the DNSSEC state of a name's zone."""
import base64
import hashlib
from collections.abc import Sequence

from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.scope import Target, in_scope, normalize_host
from cbom.net.dns import DnsStatus, Resolver

SOURCE = "dns.dnssec"

DNSSEC_ALGORITHMS: dict[int, str] = {
    1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448", 17: "SM2SM3", 23: "ECC-GOST12",
}
_FIXED_SIZES = {13: 256, 14: 384, 15: 256, 16: 456}
_RSA = {1, 5, 7, 8, 10}


def key_tag(flags: int, protocol: int, algorithm: int, key: bytes) -> int:
    """Key tag of a DNSKEY (RFC 4034, appendix B)."""
    wire = flags.to_bytes(2, "big") + bytes([protocol, algorithm]) + key
    ac = sum(b if i & 1 else b << 8 for i, b in enumerate(wire))
    ac += (ac >> 16) & 0xFFFF
    return ac & 0xFFFF


def dnskey_size(algorithm: int, key: bytes) -> int | None:
    if not key:
        return None
    if algorithm in _FIXED_SIZES:
        return _FIXED_SIZES[algorithm]
    if algorithm in _RSA:  # RFC 3110 public key layout
        e_len, offset = key[0], 1
        if e_len == 0:
            e_len, offset = int.from_bytes(key[1:3], "big"), 3
        modulus = key[offset + e_len:]
        return int.from_bytes(modulus, "big").bit_length() if modulus else None
    return None


def zone_dnssec_state(resolver: Resolver, host: str, scope: Sequence[str]) -> tuple[str | None, str]:
    """(zone apex, "signed"|"island"|"unsigned"|"undetermined"); never queries above the scope."""
    labels = normalize_host(host).split(".")
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        if not in_scope(name, scope):
            break
        soa = resolver.query(name, "SOA")
        if soa.status is DnsStatus.ERROR:
            return None, "undetermined"
        if soa.status is DnsStatus.OK and soa.canonical_name is None:
            keys = resolver.query(name, "DNSKEY")
            if keys.status is DnsStatus.ERROR:
                return name, "undetermined"
            if not (keys.status is DnsStatus.OK and keys.records):
                return name, "unsigned"
            # DNSKEY without a DS at the parent: an island of security, not chained to the root.
            ds = resolver.query(name, "DS")
            if ds.status is DnsStatus.ERROR:
                return name, "undetermined"
            return name, "signed" if ds.status is DnsStatus.OK and ds.records else "island"
    return None, "undetermined"


class DnssecCollector:
    name = SOURCE
    kinds = {"dns": False}

    def __init__(self, resolver: Resolver):
        self._resolver = resolver

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        domain = normalize_host(target.host)
        zone_key = f"dnssec:{domain}"

        def unknown(reason: str) -> list[Observation]:
            return [undetermined(AssetKind.DNSSEC_ZONE, zone_key, target.uri, SOURCE, reason, ctx.now())]

        keys = self._resolver.query(domain, "DNSKEY")
        if keys.status is DnsStatus.ERROR:
            return unknown(f"DNS error: {keys.error}")
        if keys.canonical_name is not None:
            # The DNSKEYs belong to the CNAME target's zone, not to this name.
            return unknown(f"not a zone apex (CNAME to {keys.canonical_name})")
        present = keys.status is DnsStatus.OK and bool(keys.records)
        if not present:
            # No DNSKEY: an absence only if the name really is a zone apex.
            soa = self._resolver.query(domain, "SOA")
            if soa.status is DnsStatus.ERROR:
                return unknown(f"DNS error: {soa.error}")
            if soa.status is DnsStatus.NODATA or (soa.status is DnsStatus.OK and soa.canonical_name):
                return unknown("not a zone apex")
        ds = self._resolver.query(domain, "DS")
        ds_records = None if ds.status is DnsStatus.ERROR else list(ds.records)
        attributes = {"domain": domain, "present": present, "ds_records": ds_records}
        if ds_records is None:
            attributes["gaps"] = [f"dnssec:ds_status: DNS error: {ds.error}"]
        out = [Observation(
            kind=AssetKind.DNSSEC_ZONE, key=zone_key, target=target.uri, source=SOURCE,
            method=Method.DETECTED, observed_at=ctx.now(),
            attributes=attributes)]
        for record in keys.records if present else ():
            flags_s, protocol_s, algorithm_s, key_b64 = record.split(" ", 3)
            flags, protocol, algorithm = int(flags_s), int(protocol_s), int(algorithm_s)
            key = base64.b64decode(key_b64)
            tag = key_tag(flags, protocol, algorithm, key)
            digest = hashlib.sha256(key).hexdigest()[:16]  # the tag is a checksum: two keys may share it
            out.append(Observation(
                kind=AssetKind.DNSSEC_KEY, key=f"dnskey:{domain}:{algorithm}:{tag}:{digest}",
                target=target.uri, source=SOURCE, method=Method.DETECTED, observed_at=ctx.now(),
                attributes={"domain": domain, "flags": flags, "algorithm": algorithm,
                            "algorithm_name": DNSSEC_ALGORITHMS.get(algorithm, f"ALG{algorithm}"),
                            "key_tag": tag, "role": "KSK" if flags & 1 else "ZSK",
                            "size": dnskey_size(algorithm, key)}))
        return out
