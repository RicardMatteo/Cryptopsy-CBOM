"""DANE: TLSA records published for a TLS endpoint, with the DNSSEC state of their zone."""
from collections.abc import Sequence

from cbom.collectors.dnssec import zone_dnssec_state
from cbom.core.collector import CollectorContext
from cbom.core.model import AssetKind, Method, Observation, undetermined
from cbom.core.scope import Target, in_scope, normalize_host
from cbom.net.dns import DnsStatus, Resolver

SOURCE = "dns.dane"


class DaneCollector:
    name = SOURCE
    kinds = {"tls": True, "smtp": True, "imap": True}

    def __init__(self, resolver: Resolver, scope: Sequence[str]):
        self._resolver = resolver
        self._scope = tuple(scope)

    def collect(self, target: Target, ctx: CollectorContext) -> list[Observation]:
        ctx.guard.check(target)
        host = normalize_host(target.host)
        qname = f"_{target.port}._tcp.{host}"
        key = f"dane:{qname}"
        answer = self._resolver.query(qname, "TLSA")
        if answer.status is DnsStatus.ERROR:
            return [undetermined(AssetKind.DANE, key, target.uri, SOURCE,
                                 f"DNS error: {answer.error}", ctx.now())]
        records = []
        for record in answer.records if answer.status is DnsStatus.OK else ():
            usage, selector, matching, data = record.split(" ", 3)
            records.append({"usage": int(usage), "selector": int(selector),
                            "matching_type": int(matching), "data": data})
        zone, dnssec, gaps = None, None, []
        if records:
            # TLSA found through a CNAME lives in the canonical name's zone.
            zone_host = normalize_host(answer.canonical_name) if answer.canonical_name else host
            if in_scope(zone_host, self._scope):
                zone, dnssec = zone_dnssec_state(self._resolver, zone_host, self._scope)
                if dnssec == "undetermined":
                    gaps = ["dane:dnssec: DNSSEC state of the zone could not be read"]
            else:
                dnssec = "undetermined"
                gaps = [f"dane:dnssec: the records are in an unapproved zone ({zone_host})"]
        attributes = {"name": qname, "present": bool(records), "records": records,
                      "zone": zone, "dnssec": dnssec}
        if gaps:
            attributes["gaps"] = gaps
        return [Observation(
            kind=AssetKind.DANE, key=key, target=target.uri, source=SOURCE,
            method=Method.DETECTED, observed_at=ctx.now(), attributes=attributes)]
