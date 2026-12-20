"""DKIM public keys, probed at the selectors of the MX provider and a generic list."""
import base64
import binascii
import secrets
from collections.abc import Callable, Sequence

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.scope import Target, normalize_host
from cbom.net.dns import DnsStatus, Resolver

SOURCE = "dns.dkim"
MX_PROVIDERS = (("protonmail.ch", "proton"), ("proton.me", "proton"), ("google.com", "google"),
                ("googlemail.com", "google"), ("outlook.com", "microsoft"))
PROVIDER_SELECTORS = {"proton": ("protonmail", "protonmail2", "protonmail3"),
                      "google": ("google",), "microsoft": ("selector1", "selector2")}
GENERIC_SELECTORS = ("default", "dkim", "mail", "k1", "s1", "s2")
_ALGORITHMS = {"rsa": "RSA", "ed25519": "Ed25519"}


def _provider(host: str) -> str | None:
    host = normalize_host(host)
    for suffix, provider in MX_PROVIDERS:
        if host == suffix or host.endswith("." + suffix):
            return provider
    return None


def selectors_for(mx_hosts: Sequence[str]) -> list[str]:
    selectors: list[str] = []
    for provider in (_provider(h) for h in mx_hosts):
        for s in PROVIDER_SELECTORS.get(provider, ()):
            if s not in selectors:
                selectors.append(s)
    return selectors + [s for s in GENERIC_SELECTORS if s not in selectors]


def parse_dkim_record(txt: str) -> dict[str, str] | None:
    tags: dict[str, str] = {}
    for part in txt.split(";"):
        name, sep, value = part.partition("=")
        if sep:
            tags[name.strip().lower()] = "".join(value.split())
    if "p" not in tags or tags.get("v", "DKIM1") != "DKIM1":
        return None
    return tags


def _key_size(k: str, p: str) -> int:
    """Size in bits of the decoded key; raises ValueError when unreadable."""
    try:
        raw = base64.b64decode(p, validate=True)
    except binascii.Error as exc:
        raise ValueError(f"invalid base64 ({exc})") from exc
    if k == "ed25519":
        if len(raw) == 32:  # raw key, RFC 8463
            return 256
        public = serialization.load_der_public_key(raw)  # SPKI, as some publishers emit
        if not isinstance(public, ed25519.Ed25519PublicKey):
            raise ValueError("not an Ed25519 key")
        return 256
    public = serialization.load_der_public_key(raw)
    if not isinstance(public, rsa.RSAPublicKey):
        raise ValueError("not an RSA key")
    return public.key_size


def _default_probe_label() -> str:
    return f"cbom-probe-{secrets.token_hex(8)}"


class DkimCollector:
    name = SOURCE
    kinds = {"dns": False}

    def __init__(self, resolver: Resolver, probe_label: Callable[[], str] = _default_probe_label):
        self._resolver = resolver
        self._probe_label = probe_label

    def _wildcard_records(self, domain: str) -> tuple[frozenset[str], str | None]:
        """(DKIM records served for a random selector, i.e. a `*._domainkey` wildcard, lookup error)."""
        answer = self._resolver.query(f"{self._probe_label()}._domainkey.{domain}", "TXT")
        if answer.status is DnsStatus.ERROR:
            return frozenset(), answer.error or "unknown error"
        return frozenset(txt for txt in answer.records if parse_dkim_record(txt) is not None), None

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        domain = normalize_host(target.host)
        mx = self._resolver.query(domain, "MX")
        selectors = selectors_for(list(mx.records) if mx.status is DnsStatus.OK else [])
        wildcard, wildcard_error = self._wildcard_records(domain)
        out: list[Observation] = []
        errored: list[str] = []
        wildcarded = False
        for selector in selectors:
            answer = self._resolver.query(f"{selector}._domainkey.{domain}", "TXT")
            if answer.status is DnsStatus.ERROR:
                errored.append(selector)
                continue
            if answer.status is not DnsStatus.OK:
                continue
            records = list(dict.fromkeys(txt for txt in answer.records if parse_dkim_record(txt) is not None))
            if not records:
                continue
            if wildcard.issuperset(records):
                wildcarded = True
            elif len(records) > 1:  # RFC 6376 section 3.6.2.2: the result is undefined
                out.append(Observation(
                    kind=AssetKind.DKIM_KEY, key=f"dkim:{domain}:{selector}", target=target.uri, source=SOURCE,
                    method=Method.DETECTED, observed_at=ctx.now(), determined=False,
                    attributes={"reason": "multiple DKIM records", "domain": domain, "selector": selector,
                                "records": records, "cname": answer.canonical_name}))
            else:
                out.append(self._key(target, ctx, domain, selector, records[0], parse_dkim_record(records[0]),
                                     answer.canonical_name, wildcard_error))
        reasons = []
        if wildcarded:
            reasons.append("wildcard DKIM record: selectors cannot be confirmed")
        elif not out:
            reasons.append(f"no DKIM key at known selectors (probed: {', '.join(selectors)})")
        if wildcard_error is not None:
            reasons.append(f"wildcard check failed: {wildcard_error}")
        if errored:
            reasons.append(f"DNS errors on: {', '.join(errored)}")
        if mx.status is DnsStatus.ERROR:
            reasons.append(f"MX lookup failed: {mx.error}")
        if not reasons:
            return out
        gap = undetermined(AssetKind.DKIM_KEY, f"dkim:{domain}:unknown-selectors",
                           target.uri, SOURCE, "; ".join(reasons), ctx.now())
        return [*out, gap]

    def _key(self, target, ctx, domain, selector, record, tags, cname, wildcard_error) -> Observation:
        k = tags.get("k", "rsa").lower()
        p = tags["p"]
        attrs = {"domain": domain, "selector": selector, "record": record, "cname": cname,
                 "revoked": not p, "algorithm": _ALGORITHMS.get(k, k), "size": None}
        key = f"dkim:{domain}:{selector}"
        reason = None
        if k not in _ALGORITHMS:
            reason = f"unsupported key type k={k}"
        elif p:
            try:
                attrs["size"] = _key_size(k, p)
            except (ValueError, UnsupportedAlgorithm) as exc:
                reason = str(exc)
        if reason is not None:
            return Observation(
                kind=AssetKind.DKIM_KEY, key=key, target=target.uri, source=SOURCE,
                method=Method.DETECTED, observed_at=ctx.now(), determined=False,
                attributes={**attrs, "reason": f"unparseable DKIM public key: {reason}"})
        if wildcard_error is not None:  # the record may be a wildcard's, the selector a mere guess
            attrs["gaps"] = [f"dkim:selector: wildcard check failed: {wildcard_error}"]
        return Observation(kind=AssetKind.DKIM_KEY, key=key, target=target.uri, source=SOURCE,
                           method=Method.DETECTED, observed_at=ctx.now(), attributes=attrs,
                           weak=wildcard_error is not None)
