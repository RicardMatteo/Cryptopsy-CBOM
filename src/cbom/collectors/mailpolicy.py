"""SPF and DMARC presence, read from public DNS TXT records."""
from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.scope import Target, normalize_host
from cbom.net.dns import DnsStatus, Resolver


def _is_spf(txt: str) -> bool:
    words = txt.split()
    return bool(words) and words[0].lower() == "v=spf1"


def _is_dmarc(txt: str) -> bool:
    return txt.lstrip().lower().startswith("v=dmarc1")


def _dmarc_policy(record: str) -> str | None:
    for tag in record.split(";"):
        name, _, value = tag.partition("=")
        if name.strip().lower() == "p":
            return value.strip()
    return None


_LABELS = {"spf": "v=spf1", "dmarc": "v=DMARC1"}


class MailPolicyCollector:
    name = "dns.mailpolicy"
    kinds = {"dns": False}

    def __init__(self, resolver: Resolver):
        self._resolver = resolver

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        domain = normalize_host(target.host)
        return [
            self._policy("spf", domain, domain, _is_spf, target, ctx),
            self._policy("dmarc", domain, f"_dmarc.{domain}", _is_dmarc, target, ctx),
        ]

    def _policy(self, policy, domain, qname, matches, target, ctx) -> Observation:
        key = f"{policy}:{domain}"
        answer = self._resolver.query(qname, "TXT")
        if answer.status is DnsStatus.ERROR:
            return undetermined(AssetKind.MAIL_POLICY, key, target.uri, self.name,
                                f"DNS error: {answer.error}", ctx.now())
        records = [r for r in answer.records if matches(r)]
        if len(records) > 1:  # RFC 7208 section 4.5, RFC 7489 section 6.6.3: no policy applies
            return Observation(
                kind=AssetKind.MAIL_POLICY, key=key, target=target.uri, source=self.name,
                method=Method.DETECTED, observed_at=ctx.now(), determined=False,
                attributes={"policy": policy, "domain": domain, "records": records,
                            "reason": f"multiple {_LABELS[policy]} records"})
        attributes = {"policy": policy, "domain": domain,
                      "present": bool(records), "records": records}
        if policy == "dmarc" and records:
            attributes["dmarc_policy"] = _dmarc_policy(records[0])
        return Observation(kind=AssetKind.MAIL_POLICY, key=key, target=target.uri,
                           source=self.name, method=Method.DETECTED,
                           observed_at=ctx.now(), attributes=attributes)
