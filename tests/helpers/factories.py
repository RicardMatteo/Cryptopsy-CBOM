from collections.abc import Iterable
from datetime import UTC, datetime
from cbom.core.model import AssetKind, Method, Observation
from cbom.core.collector import CollectorContext
from cbom.core.pacing import ScanSettings
from cbom.core.scope import ScopeGuard, Target

T0 = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)

def make_observation(**overrides) -> Observation:
    fields = dict(kind=AssetKind.PROTOCOL, key="protocol:www.example.com:443:TLSv1.2",
                  target="tls://www.example.com:443", source="test", method=Method.DETECTED,
                  observed_at=T0, attributes={"version": "TLSv1.2"})
    fields.update(overrides)
    return Observation(**fields)

KINDS = {"tls": True, "smtp": True, "imap": True, "dns": False, "ssh": True}


def make_ctx(approved: Iterable[Target],
             settings: ScanSettings = ScanSettings(interval_s=0, allow_private=True)) -> CollectorContext:
    """Test servers listen on 127.0.0.1, whatever name leads there: hence `allow_private`."""
    return CollectorContext(guard=ScopeGuard(approved), settings=settings, now=lambda: T0)
