from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class Method(StrEnum):
    DETECTED = "detected"
    DECLARED = "declared"
    INFERRED = "inferred"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AssetKind(StrEnum):
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    STARTTLS = "starttls"
    MAIL_POLICY = "mail-policy"
    SERVICE = "service"
    COLLECTOR_ERROR = "collector-error"
    TLS_GROUP = "tls-group"
    DNSSEC_ZONE = "dnssec-zone"
    DNSSEC_KEY = "dnssec-key"
    DKIM_KEY = "dkim-key"
    DANE = "dane"
    SSH_SERVER = "ssh-server"
    SSH_ALGORITHM = "ssh-algorithm"
    SSH_HOST_KEY = "ssh-host-key"


def confidence_for(method: Method, *, weak: bool = False) -> Confidence:
    """Confidence derived from the method, one step lower when the collector marks its evidence `weak`."""
    if method is Method.DETECTED:
        return Confidence.MEDIUM if weak else Confidence.HIGH
    if method is Method.INFERRED and not weak:
        return Confidence.MEDIUM
    return Confidence.LOW


@dataclass(frozen=True)
class Observation:
    kind: AssetKind
    key: str
    target: str
    source: str
    method: Method
    observed_at: datetime
    attributes: dict[str, Any] = field(default_factory=dict)
    determined: bool = True
    weak: bool = False

    def __post_init__(self) -> None:
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware")
        json.dumps(self.attributes)

    @property
    def confidence(self) -> Confidence:
        return confidence_for(self.method, weak=self.weak)

    @property
    def partial_gaps(self) -> tuple[str, ...]:
        """What is missing from a determined observation: "<property>: <reason>", set by collectors
        in the `gaps` attribute. Progress, summary and export all rely on this one rule."""
        gaps = self.attributes.get("gaps")
        if not self.determined or gaps is None:
            return ()
        return tuple(map(str, gaps)) if isinstance(gaps, (list, tuple)) else (str(gaps),)  # damaged row


def undetermined(kind: AssetKind, key: str, target: str, source: str,
                 reason: str, observed_at: datetime, *, detail: str | None = None) -> Observation:
    """A gap. `reason` is for the reader; `detail` keeps the raw technical text when it says more."""
    attributes = {"reason": reason} if detail is None else {"reason": reason, "detail": detail}
    return Observation(kind=kind, key=key, target=target, source=source,
                       method=Method.DETECTED, observed_at=observed_at,
                       attributes=attributes, determined=False)
