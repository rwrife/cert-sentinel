# cert-sentinel

Scan hosts and endpoints for TLS/SSL certificates and warn before they expire.

## Project overview

**cert-sentinel** is a small command-line tool that connects to a list of
hosts (or reads local certificate files), inspects their TLS/SSL certificates,
and reports which ones are expiring soon, already expired, or otherwise
unhealthy (self-signed, wrong hostname, weak signature). It is designed to run
unattended — from a laptop, a CI pipeline, or a cron job — and to surface a
clear, actionable list of certificates that need attention before they cause an
outage.

## Motivation

Expired TLS certificates remain one of the most common and most avoidable
causes of production incidents. The failure mode is silent: everything works
right up until midnight on the expiry date, and then every client starts
rejecting connections. Teams often only find out when users do.

cert-sentinel exists to make certificate expiry a boring, monitored,
scheduled check instead of a 2 a.m. surprise. Point it at your endpoints once,
run it daily, and get a heads-up days or weeks before anything breaks.

## Use cases

- **SRE / ops engineers** who want a daily digest of certs expiring within N days.
- **Developers** validating that a freshly deployed endpoint serves a valid chain.
- **CI pipelines** that fail a build if any monitored endpoint is within the
  danger window.
- **Security reviews** flagging self-signed, weak, or hostname-mismatched certs.

## Installation

### Install from a local checkout

```bash
git clone https://github.com/rwrife/cert-sentinel.git
cd cert-sentinel
python3 -m pip install .
```

### Install directly from GitHub

```bash
python3 -m pip install git+https://github.com/rwrife/cert-sentinel.git
```

After install, verify the CLI is available:

```bash
cert-sentinel --help
```

## Usage

```bash
# 1) Check a single host (defaults to port 443)
cert-sentinel check example.com

# 2) Check several endpoints with a custom warning window
cert-sentinel check example.com:443 api.example.com:8443 --warn-days 30

# 3) Read targets from a file and emit JSON for automation
cert-sentinel check --targets hosts.txt --warn-days 14 --json
```

The `check` command currently supports:
- positional `host` / `host:port` targets
- `--targets` file input (one `host[:port]` per line, comments allowed)
- `--warn-days` threshold tuning
- `--json` machine-readable output

Exit codes are automation-friendly:

- `0` — all certificates healthy and outside the warning window
- `1` — one or more certificates are in warning/expired/not-yet-valid state
- `2` — one or more target fetch/parse errors occurred

## Example workflows

**Daily cron digest:**

```bash
0 8 * * * cert-sentinel check --targets /etc/cert-sentinel/hosts.txt \
  --warn-days 21 --json > /var/log/cert-sentinel.json
```

**CI gate:**

```bash
cert-sentinel check --targets endpoints.txt --warn-days 7 || {
  echo "A monitored certificate is expiring within 7 days"; exit 1;
}
```

## Current status / next milestones

- [x] Repo bootstrapped with README and PLAN
- [x] Core certificate fetch + parse (M1)
- [x] Expiry evaluation and warning window (M1)
- [x] Targets file + multi-host scanning (M2)
- [x] JSON output + machine-friendly exit codes (M2)
- [x] Health checks: self-signed, hostname mismatch, weak signature (M3)
- [x] Packaging and installation docs (M3)

See [PLAN.md](./PLAN.md) for scope, approach, and milestones, and the
[issue tracker](https://github.com/rwrife/cert-sentinel/issues) for the current
backlog.
