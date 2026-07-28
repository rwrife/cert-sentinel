"""Certificate evaluation helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import ipaddress

from cert_sentinel.inspect import CertificateInfo


@dataclass(slots=True)
class EvaluationResult:
    """Classification result for a certificate relative to a warning window."""

    status: str
    days_remaining: int
    self_signed: bool = False
    hostname_mismatch: bool = False
    weak_signature: bool = False

    @property
    def flags(self) -> list[str]:
        values: list[str] = []
        if self.self_signed:
            values.append("self_signed")
        if self.hostname_mismatch:
            values.append("hostname_mismatch")
        if self.weak_signature:
            values.append("weak_signature")
        return values


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _is_weak_signature(signature_algorithm: str | None) -> bool:
    if not signature_algorithm:
        return False
    normalized = "".join(ch for ch in signature_algorithm.lower() if ch.isalnum())
    return any(weak in normalized for weak in ("md2", "md4", "md5", "sha1"))


def _matches_dns_pattern(pattern: str, host: str) -> bool:
    pattern = pattern.lower()
    host = host.lower()
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if "." not in host:
            return False
        host_rest = host.split(".", 1)[1]
        return host_rest == suffix
    return host == pattern


def _hostname_matches(cert_info: CertificateInfo, requested_host: str) -> bool:
    host = requested_host.strip().lower().rstrip(".")
    if not host:
        return True

    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None

    san_entries = [entry.strip().lower().rstrip(".") for entry in cert_info.subject_alt_names if entry.strip()]
    if host_ip is not None:
        if san_entries:
            return any(entry == host for entry in san_entries)
        return cert_info.subject_common_name is not None and cert_info.subject_common_name.lower().rstrip(".") == host

    dns_candidates = san_entries[:]
    if dns_candidates:
        return any(_matches_dns_pattern(pattern, host) for pattern in dns_candidates)

    if cert_info.subject_common_name is None:
        return False
    return _matches_dns_pattern(cert_info.subject_common_name.strip().lower().rstrip("."), host)


def evaluate(
    cert_info: CertificateInfo,
    warn_days: int = 30,
    *,
    requested_host: str | None = None,
    now: datetime | None = None,
) -> EvaluationResult:
    """Evaluate certificate freshness against ``warn_days``.

    Statuses:
    - ``ok``: currently valid and outside warning window
    - ``warning``: currently valid but expiring in fewer than ``warn_days`` days
    - ``expired``: ``not_after`` has passed
    - ``not_yet_valid``: current time is before ``not_before``
    """

    if not isinstance(warn_days, int) or warn_days < 0:
        raise ValueError("warn_days must be a non-negative integer")

    current_time = _as_utc(now or datetime.now(UTC))
    not_before = _as_utc(cert_info.not_before)
    not_after = _as_utc(cert_info.not_after)

    days_remaining = (not_after - current_time).days

    self_signed = cert_info.is_self_signed
    weak_signature = _is_weak_signature(cert_info.signature_algorithm)
    hostname_mismatch = False
    if requested_host:
        hostname_mismatch = not _hostname_matches(cert_info, requested_host)

    if current_time < not_before:
        status = "not_yet_valid"
    elif current_time >= not_after:
        status = "expired"
    elif days_remaining < warn_days:
        status = "warning"
    elif self_signed or hostname_mismatch or weak_signature:
        status = "warning"
    else:
        status = "ok"

    return EvaluationResult(
        status=status,
        days_remaining=days_remaining,
        self_signed=self_signed,
        hostname_mismatch=hostname_mismatch,
        weak_signature=weak_signature,
    )
