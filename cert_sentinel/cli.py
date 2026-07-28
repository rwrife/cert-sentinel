"""Command-line interface for cert-sentinel."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Sequence

from cert_sentinel.evaluate import evaluate
from cert_sentinel.fetch import CertificateFetchError, fetch_certificate
from cert_sentinel.inspect import inspect_certificate

DEFAULT_PORT = 443


@dataclass(slots=True)
class CheckRow:
    target: str
    host: str | None
    port: int | None
    status: str
    days_remaining: int | None
    not_after: str | None
    issuer: str | None
    flags: list[str]
    self_signed: bool
    hostname_mismatch: bool
    weak_signature: bool
    error: str | None = None


def _parse_target(target: str) -> tuple[str, int]:
    if not target:
        raise ValueError("target must be a non-empty string")

    if ":" not in target:
        return target, DEFAULT_PORT

    host, port_text = target.rsplit(":", 1)
    if not host:
        raise ValueError(f"invalid target {target!r}: host is empty")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError(f"invalid target {target!r}: port must be an integer") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"invalid target {target!r}: port must be in range 1..65535")
    return host, port


def _format_expiry(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.date().isoformat()


def _load_targets_file(path: str) -> list[str]:
    targets: list[str] = []
    for raw_line in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        targets.append(line)
    return targets


def _summarize_rows(rows: list[CheckRow]) -> dict[str, int]:
    summary = {"ok": 0, "warning": 0, "expired": 0, "not_yet_valid": 0, "error": 0}
    for row in rows:
        if row.status in summary:
            summary[row.status] += 1
    return summary


def _render_table(rows: list[CheckRow]) -> str:
    headers = ["TARGET", "STATUS", "FLAGS", "DAYS", "EXPIRY"]
    table_rows: list[list[str]] = []

    for row in rows:
        days = "-" if row.days_remaining is None else str(row.days_remaining)
        expiry = row.not_after or "-"
        flags = ",".join(row.flags) if row.flags else "-"
        if row.error:
            expiry = f"error: {row.error}"
        table_rows.append([row.target, row.status, flags, days, expiry])

    widths = [len(h) for h in headers]
    for table_row in table_rows:
        for i, value in enumerate(table_row):
            widths[i] = max(widths[i], len(value))

    def _fmt(values: list[str]) -> str:
        return "  ".join(value.ljust(widths[i]) for i, value in enumerate(values))

    separator = "  ".join("-" * width for width in widths)
    lines = [_fmt(headers), separator]
    lines.extend(_fmt(row) for row in table_rows)

    summary = _summarize_rows(rows)
    lines.append("")
    lines.append(
        "summary: "
        f"ok={summary['ok']} "
        f"warning={summary['warning']} "
        f"expired={summary['expired']} "
        f"not_yet_valid={summary['not_yet_valid']} "
        f"error={summary['error']}"
    )
    return "\n".join(lines)


def _render_json(rows: list[CheckRow]) -> str:
    payload = [
        {
            "target": row.target,
            "host": row.host,
            "port": row.port,
            "status": row.status,
            "days_remaining": row.days_remaining,
            "not_after": row.not_after,
            "issuer": row.issuer,
            "flags": row.flags,
            "self_signed": row.self_signed,
            "hostname_mismatch": row.hostname_mismatch,
            "weak_signature": row.weak_signature,
            "error": row.error,
        }
        for row in rows
    ]
    return json.dumps(payload, indent=2)


def _run_check(targets: Sequence[str], warn_days: int) -> tuple[list[CheckRow], int]:
    rows: list[CheckRow] = []
    saw_error = False
    saw_unhealthy = False

    for target in targets:
        try:
            host, port = _parse_target(target)
            cert = fetch_certificate(host, port=port)
            cert_info = inspect_certificate(cert)
            evaluation = evaluate(cert_info, warn_days=warn_days, requested_host=host)

            status = evaluation.status
            if status != "ok":
                saw_unhealthy = True

            rendered_target = f"{host}:{port}" if port != DEFAULT_PORT else host
            rows.append(
                CheckRow(
                    target=rendered_target,
                    host=host,
                    port=port,
                    status=status,
                    days_remaining=evaluation.days_remaining,
                    not_after=_format_expiry(cert_info.not_after),
                    issuer=cert_info.issuer,
                    flags=evaluation.flags,
                    self_signed=evaluation.self_signed,
                    hostname_mismatch=evaluation.hostname_mismatch,
                    weak_signature=evaluation.weak_signature,
                )
            )
        except CertificateFetchError as exc:
            saw_error = True
            rows.append(
                CheckRow(
                    target=target,
                    host=exc.host,
                    port=exc.port,
                    status="error",
                    days_remaining=None,
                    not_after=None,
                    issuer=None,
                    flags=[],
                    self_signed=False,
                    hostname_mismatch=False,
                    weak_signature=False,
                    error=str(exc),
                )
            )
        except ValueError as exc:
            saw_error = True
            rows.append(
                CheckRow(
                    target=target,
                    host=None,
                    port=None,
                    status="error",
                    days_remaining=None,
                    not_after=None,
                    issuer=None,
                    flags=[],
                    self_signed=False,
                    hostname_mismatch=False,
                    weak_signature=False,
                    error=str(exc),
                )
            )

    if saw_error:
        exit_code = 2
    elif saw_unhealthy:
        exit_code = 1
    else:
        exit_code = 0

    return rows, exit_code


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cert-sentinel", description="Check TLS certificate freshness")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="check certificate status for one or more hosts")
    check_parser.add_argument("targets", nargs="*", help="host or host:port targets")
    check_parser.add_argument(
        "--targets",
        dest="targets_file",
        help="path to a file with one host[:port] target per line",
    )
    check_parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="warning threshold in days before expiry (default: 30)",
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="emit machine-readable JSON output",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        targets = list(args.targets)
        if args.targets_file:
            targets.extend(_load_targets_file(args.targets_file))
        if not targets:
            parser.error("check requires at least one target via arguments or --targets")

        rows, exit_code = _run_check(targets, warn_days=args.warn_days)
        if args.json_output:
            print(_render_json(rows))
        else:
            print(_render_table(rows))
        return exit_code

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
