"""MTA-STS and TLS-RPT presence (DNS TXT) and the MTA-STS policy, fetched only from an approved host."""
from collections.abc import Callable

from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.scope import OutOfScopeError, Target, normalize_host
from cbom.net.dns import DnsStatus, Resolver
from cbom.net.mtasts import FetchedPolicy, PolicyFetchError, parse_mta_sts_policy

SOURCE = "mail.mtasts"


def _is_sts(txt: str) -> bool:
    return txt.lstrip().startswith("v=STSv1")


def _is_tls_rpt(txt: str) -> bool:
    return txt.lstrip().startswith("v=TLSRPTv1")


_LABELS = {"mta-sts": "v=STSv1", "tls-rpt": "v=TLSRPTv1"}


class MtaStsCollector:
    name = SOURCE
    kinds = {"dns": False}

    def __init__(self, resolver: Resolver, fetch: Callable[[str, float], FetchedPolicy]):
        self._resolver = resolver
        self._fetch = fetch

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        domain = normalize_host(target.host)
        return [
            self._policy("mta-sts", domain, f"_mta-sts.{domain}", _is_sts, target, ctx),
            self._policy("tls-rpt", domain, f"_smtp._tls.{domain}", _is_tls_rpt, target, ctx),
        ]

    def _policy(self, policy, domain, qname, matches, target, ctx) -> Observation:
        key = f"{policy}:{domain}"
        answer = self._resolver.query(qname, "TXT")
        if answer.status is DnsStatus.ERROR:
            return undetermined(AssetKind.MAIL_POLICY, key, target.uri, self.name,
                                f"DNS error: {answer.error}", ctx.now())
        records = [r for r in answer.records if matches(r)]
        if len(records) > 1:  # RFC 8461 section 3.1: more than one record is no valid policy
            return undetermined(AssetKind.MAIL_POLICY, key, target.uri, self.name,
                                f"multiple {_LABELS[policy]} records", ctx.now())
        attributes = {"policy": policy, "domain": domain,
                      "present": bool(records), "records": records}
        if policy == "mta-sts" and records:
            attributes["sts_policy"], attributes["sts_policy_reason"], framed = self._read_policy(domain, ctx)
            gaps = []
            if attributes["sts_policy"] is None:
                gaps.append(f"mtasts:mode: {attributes['sts_policy_reason']}")
            if not framed:
                gaps.append("mtasts:policy: policy may be truncated")
            if gaps:
                attributes["gaps"] = gaps
        return Observation(kind=AssetKind.MAIL_POLICY, key=key, target=target.uri,
                           source=self.name, method=Method.DETECTED,
                           observed_at=ctx.now(), attributes=attributes)

    def _read_policy(self, domain: str, ctx: CollectorContext) -> tuple[dict | None, str | None, bool]:
        """(policy, reason when there is none, False if an answer came that may be truncated)."""
        policy_host = Target("tls", f"mta-sts.{domain}", 443)
        try:
            ctx.guard.check(policy_host)  # approval probe, never propagated
        except OutOfScopeError:
            return None, f"tls mta-sts.{domain}:443 is not an approved target", True
        try:
            fetched = self._fetch(domain, ctx.settings.network_timeout_s)
        except PolicyFetchError as exc:
            return None, f"policy fetch failed: {exc}", True
        try:
            p = parse_mta_sts_policy(fetched.text)
        except ValueError as exc:
            return None, f"invalid policy: {exc}", fetched.framed
        return {"mode": p.mode, "mx": list(p.mx), "max_age": p.max_age}, None, fetched.framed
