from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from cert_sentinel.cli import main
from cert_sentinel.evaluate import EvaluationResult
from cert_sentinel.fetch import CertificateFetchError
from cert_sentinel.inspect import CertificateInfo


def _cert_info(not_after: datetime) -> CertificateInfo:
    return CertificateInfo(
        subject_common_name="example.test",
        subject_alt_names=["example.test"],
        not_before=datetime.now(UTC) - timedelta(days=1),
        not_after=not_after,
        subject="CN=example.test",
        issuer="CN=Example Issuer",
        is_self_signed=False,
        signature_algorithm="sha256",
    )


def test_check_single_host_prints_one_row_and_exit_zero(monkeypatch, capsys) -> None:
    fake_cert = object()

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", lambda host, port=443: fake_cert)
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 2, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr(
        "cert_sentinel.cli.evaluate",
        lambda cert_info, warn_days=30, requested_host=None: EvaluationResult(status="ok", days_remaining=31),
    )

    exit_code = main(["check", "example.com"])

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "TARGET" in output
    assert "example.com" in output
    assert "ok" in output
    assert "31" in output


def test_check_multiple_hosts_and_warn_days_are_honored(monkeypatch, capsys) -> None:
    warn_days_seen: list[int] = []

    def _fake_fetch(host: str, port: int = 443):
        return f"{host}:{port}"

    def _fake_inspect(_cert):
        return _cert_info(datetime(2026, 3, 1, tzinfo=UTC))

    def _fake_evaluate(cert_info, warn_days=30, requested_host=None):
        warn_days_seen.append(warn_days)
        return EvaluationResult(status="ok", days_remaining=22)

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", _fake_fetch)
    monkeypatch.setattr("cert_sentinel.cli.inspect_certificate", _fake_inspect)
    monkeypatch.setattr("cert_sentinel.cli.evaluate", _fake_evaluate)

    exit_code = main(["check", "a.test", "b.test:8443", "--warn-days", "7"])

    assert exit_code == 0
    assert warn_days_seen == [7, 7]

    output = capsys.readouterr().out
    assert "a.test" in output
    assert "b.test:8443" in output



def test_check_returns_exit_one_for_warning_or_expired(monkeypatch, capsys) -> None:
    statuses = iter([
        EvaluationResult(status="warning", days_remaining=5),
        EvaluationResult(status="expired", days_remaining=-1),
    ])

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", lambda host, port=443: object())
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 1, 20, tzinfo=UTC)),
    )
    monkeypatch.setattr("cert_sentinel.cli.evaluate", lambda cert_info, warn_days=30, requested_host=None: next(statuses))

    exit_code = main(["check", "warn.test", "expired.test"])

    assert exit_code == 1
    output = capsys.readouterr().out
    assert "warning" in output
    assert "expired" in output



def test_check_returns_exit_two_when_any_target_errors(monkeypatch, capsys) -> None:
    def _fake_fetch(host: str, port: int = 443):
        if host == "bad.test":
            raise CertificateFetchError(host, port, "TLS failed")
        return object()

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", _fake_fetch)
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 5, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr(
        "cert_sentinel.cli.evaluate",
        lambda cert_info, warn_days=30, requested_host=None: EvaluationResult(status="ok", days_remaining=60),
    )

    exit_code = main(["check", "ok.test", "bad.test"])

    assert exit_code == 2
    output = capsys.readouterr().out
    assert "ok.test" in output
    assert "bad.test" in output
    assert "error" in output


def test_check_json_output_is_parseable_and_includes_error_objects(monkeypatch, capsys) -> None:
    def _fake_fetch(host: str, port: int = 443):
        if host == "bad.test":
            raise CertificateFetchError(host, port, "TLS failed")
        return object()

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", _fake_fetch)
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 5, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr(
        "cert_sentinel.cli.evaluate",
        lambda cert_info, warn_days=30, requested_host=None: EvaluationResult(status="warning", days_remaining=5),
    )

    exit_code = main(["check", "ok.test", "bad.test", "--json"])

    assert exit_code == 2
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert len(payload) == 2

    ok_row = payload[0]
    assert ok_row["host"] == "ok.test"
    assert ok_row["port"] == 443
    assert ok_row["status"] == "warning"
    assert ok_row["days_remaining"] == 5
    assert ok_row["not_after"] == "2026-05-01"
    assert ok_row["issuer"] == "CN=Example Issuer"
    assert ok_row["flags"] == []
    assert ok_row["self_signed"] is False
    assert ok_row["hostname_mismatch"] is False
    assert ok_row["weak_signature"] is False
    assert ok_row["error"] is None

    bad_row = payload[1]
    assert bad_row["host"] == "bad.test"
    assert bad_row["port"] == 443
    assert bad_row["status"] == "error"
    assert bad_row["days_remaining"] is None
    assert bad_row["flags"] == []
    assert bad_row["self_signed"] is False
    assert bad_row["hostname_mismatch"] is False
    assert bad_row["weak_signature"] is False
    assert bad_row["error"] is not None
    assert "TLS failed" in bad_row["error"]


def test_check_json_mode_preserves_warning_exit_code(monkeypatch, capsys) -> None:
    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", lambda host, port=443: object())
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 2, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr(
        "cert_sentinel.cli.evaluate",
        lambda cert_info, warn_days=30, requested_host=None: EvaluationResult(status="warning", days_remaining=5),
    )

    exit_code = main(["check", "warn.test", "--json"])

    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["status"] == "warning"


def test_check_table_output_includes_health_flags(monkeypatch, capsys) -> None:
    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", lambda host, port=443: object())
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 2, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr(
        "cert_sentinel.cli.evaluate",
        lambda cert_info, warn_days=30, requested_host=None: EvaluationResult(
            status="warning",
            days_remaining=20,
            self_signed=True,
            hostname_mismatch=True,
            weak_signature=True,
        ),
    )

    exit_code = main(["check", "warn.test"])

    assert exit_code == 1
    output = capsys.readouterr().out
    assert "FLAGS" in output
    assert "self_signed,hostname_mismatch,weak_signature" in output


def test_check_targets_file_scans_each_target_and_ignores_comments(monkeypatch, capsys, tmp_path) -> None:
    targets_file = tmp_path / "hosts.txt"
    targets_file.write_text("\n# primary hosts\na.test\n\n  b.test:8443\n# trailing comment\n", encoding="utf-8")

    seen_targets: list[tuple[str, int]] = []

    def _fake_fetch(host: str, port: int = 443):
        seen_targets.append((host, port))
        return object()

    statuses = iter([
        EvaluationResult(status="ok", days_remaining=50),
        EvaluationResult(status="warning", days_remaining=3),
    ])

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", _fake_fetch)
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 5, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr("cert_sentinel.cli.evaluate", lambda cert_info, warn_days=30, requested_host=None: next(statuses))

    exit_code = main(["check", "--targets", str(targets_file), "--warn-days", "14"])

    assert exit_code == 1
    assert seen_targets == [("a.test", 443), ("b.test", 8443)]

    output = capsys.readouterr().out
    assert "a.test" in output
    assert "b.test:8443" in output
    assert "summary: ok=1 warning=1 expired=0 not_yet_valid=0 error=0" in output


def test_check_targets_file_errors_are_reported_without_aborting(monkeypatch, capsys, tmp_path) -> None:
    targets_file = tmp_path / "hosts.txt"
    targets_file.write_text("ok.test\n# comment\nboom.test\n", encoding="utf-8")

    def _fake_fetch(host: str, port: int = 443):
        if host == "boom.test":
            raise CertificateFetchError(host, port, "network timeout")
        return object()

    monkeypatch.setattr("cert_sentinel.cli.fetch_certificate", _fake_fetch)
    monkeypatch.setattr(
        "cert_sentinel.cli.inspect_certificate",
        lambda cert: _cert_info(datetime(2026, 5, 1, tzinfo=UTC)),
    )
    monkeypatch.setattr(
        "cert_sentinel.cli.evaluate",
        lambda cert_info, warn_days=30, requested_host=None: EvaluationResult(status="ok", days_remaining=60),
    )

    exit_code = main(["check", "--targets", str(targets_file)])

    assert exit_code == 2
    output = capsys.readouterr().out
    assert "ok.test" in output
    assert "boom.test" in output
    assert "error" in output
    assert "summary: ok=1 warning=0 expired=0 not_yet_valid=0 error=1" in output
