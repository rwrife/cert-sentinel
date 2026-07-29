from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from cert_sentinel.evaluate import evaluate
from cert_sentinel.inspect import CertificateInfo


def _cert_info(*, not_before: datetime, not_after: datetime) -> CertificateInfo:
    return CertificateInfo(
        subject_common_name="example.test",
        subject_alt_names=["example.test"],
        not_before=not_before,
        not_after=not_after,
        subject="CN=example.test",
        issuer="CN=Example Issuer",
        is_self_signed=False,
        signature_algorithm="sha256",
    )


def test_evaluate_returns_status_and_days_remaining() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=90),
    )

    result = evaluate(info, warn_days=30, now=now)

    assert result.status == "ok"
    assert result.days_remaining == 90


def test_evaluate_marks_warning_when_expiry_is_within_window() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=7),
    )

    result = evaluate(info, warn_days=30, now=now)

    assert result.status == "warning"
    assert result.days_remaining == 7


def test_evaluate_does_not_warn_when_expiry_is_exactly_warn_window() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=30),
    )

    result = evaluate(info, warn_days=30, now=now)

    assert result.status == "ok"
    assert result.days_remaining == 30


def test_evaluate_warn_window_is_configurable() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=10),
    )

    assert evaluate(info, warn_days=7, now=now).status == "ok"
    assert evaluate(info, warn_days=14, now=now).status == "warning"


def test_evaluate_marks_expired_when_not_after_has_passed() -> None:
    now = datetime(2026, 1, 10, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=30),
        not_after=now - timedelta(hours=1),
    )

    result = evaluate(info, warn_days=30, now=now)

    assert result.status == "expired"
    assert result.days_remaining == -1


def test_evaluate_marks_not_yet_valid_distinctly() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now + timedelta(hours=12),
        not_after=now + timedelta(days=30),
    )

    result = evaluate(info, warn_days=30, now=now)

    assert result.status == "not_yet_valid"
    assert result.days_remaining == 30


def test_evaluate_sets_self_signed_flag() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=30),
    )
    info.is_self_signed = True

    result = evaluate(info, warn_days=14, now=now, requested_host="example.test")

    assert result.status == "warning"
    assert result.self_signed is True
    assert "self_signed" in result.flags


def test_evaluate_sets_hostname_mismatch_flag() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=30),
    )

    result = evaluate(info, warn_days=14, now=now, requested_host="other.test")

    assert result.status == "warning"
    assert result.hostname_mismatch is True
    assert "hostname_mismatch" in result.flags


def test_evaluate_sets_weak_signature_flag_for_sha1() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=30),
    )
    info.signature_algorithm = "sha1"

    result = evaluate(info, warn_days=14, now=now, requested_host="example.test")

    assert result.status == "warning"
    assert result.weak_signature is True
    assert "weak_signature" in result.flags


@pytest.mark.parametrize("warn_days", [-1, 3.5])
def test_evaluate_rejects_invalid_warn_days(warn_days: int) -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    info = _cert_info(
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=10),
    )

    with pytest.raises(ValueError):
        evaluate(info, warn_days=warn_days, now=now)
