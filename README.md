# Sagad

**Test your undo code before you need it — crash-test scripts, MCP tools, and HTTP/SQL mutations in CI.**

[![CI](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/ci.yml)
[![Live Sandbox Verify](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml/badge.svg)](https://github.com/ArulSrivastva/Sagad/actions/workflows/sandbox-verify.yml)
[![Latest Release](https://img.shields.io/github/v/release/ArulSrivastva/Sagad)](https://github.com/ArulSrivastva/Sagad/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/sagad)](https://pypi.org/project/sagad/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`sagactl verify` runs deterministic fault-injection checks against any undo implementation—no-op 200 OKs, partial restores, duplicate retries, mid-flight timeouts, concurrent mutations, and revoked auth—proving whether target state actually returns to baseline `S0`. When you also need runtime enforcement, the `sagad` MCP gateway records writes in a durable SQLite/Postgres saga ledger and orchestrates LIFO rollbacks with DLQ and leftovers reporting.

---

## Try It in 10 Seconds (`sagactl demo`)

Zero Docker, zero API keys, zero YAML authoring:

```bash
go install github.com/ArulSrivastva/Sagad/cmd/sagactl@latest
sagactl demo
```

Real captured output (embedded SQLite ledger + strict in-process Stripe simulator):

```text
Sagad Zero-Setup Demo (embedded SQLite ledger + strict in-process Stripe simulator)

[1/2] Testing lying no-op undo (target returns 200 OK without restoring balance)...
Sagad Fault Verification Report: demo.stripe.customer_balance.credit (mode=manifest)
PHASE                            STATUS     TIME  DETAIL
HAPPY_PATH_ROUNDTRIP             FAIL       39ms  target state NOT restored after undo (silent leak): S0={"prior_balance":0} S1={"prior_balance":-4500} S2={"prior_balance":-4500}
CLIENT_RETRY_DEDUP               FAIL       37ms  dedup rollback leaked state: S0={"prior_balance":-4500} S2={"prior_balance":-9000}
MID_FORWARD_TIMEOUT_UNKNOWN      PASS       30ms  dropped response entered UNKNOWN and failed safe (PARTIALLY_COMPENSATED, dlq=1, S2={"prior_balance":-13500})
CONCURRENT_DRIFT_CAS             SKIP        0ms  no --drift-hook supplied for external state mutation
MID_COMPENSATE_CRASH_RECOVERY    FAIL      162ms  target state NOT restored after compensation crash recovery: S0={"prior_balance":-13500} S1={"prior_balance":-18000} S2={"prior_balance":-18000}
GUARD_OR_GATE_BOUNDARY           SKIP        0ms  cannot inject live guard-triggering target state without setup hook
Summary: 1 passed, 3 failed, 0 unverified, 2 skipped (268ms)

Leftovers Report: demo.stripe.customer_balance.credit (reason=RESIDUAL_STATE_AFTER_UNDO)
  What was undone:
    - (none confirmed)
  What is left over:
    - Residual $.prior_balance: expected 0, still -4500
    - Residual $.prior_balance: expected -13500, still -18000

[2/2] Testing fixed idempotent undo (all 6 fault phases)...
Sagad Fault Verification Report: demo.stripe.customer_balance.credit (mode=manifest)
PHASE                            STATUS     TIME  DETAIL
HAPPY_PATH_ROUNDTRIP             PASS       39ms  verified S0={"prior_balance":0} -> S1={"prior_balance":-4500} -> S2={"prior_balance":0} (COMPENSATED)
CLIENT_RETRY_DEDUP               PASS       38ms  retry deduped (step_seq=1, S1==S1_retry={"prior_balance":-4500}, restored S2={"prior_balance":0})
MID_FORWARD_TIMEOUT_UNKNOWN      PASS       30ms  dropped response entered UNKNOWN and failed safe (PARTIALLY_COMPENSATED, dlq=1, S2={"prior_balance":-4500})
CONCURRENT_DRIFT_CAS             SKIP        0ms  no --drift-hook supplied for external state mutation
MID_COMPENSATE_CRASH_RECOVERY    PASS       87ms  compensation crash recovered safely S0={"prior_balance":-4500} -> S1={"prior_balance":-9000} -> S2={"prior_balance":-4500} (status=COMPENSATED, dlq=0)
GUARD_OR_GATE_BOUNDARY           SKIP        0ms  cannot inject live guard-triggering target state without setup hook
Summary: 4 passed, 0 failed, 0 unverified, 2 skipped (194ms)
```

---

## Verify Any Script or Watch Live Traffic (Zero YAML)

Test any undo in Bash, Python, Node, Go, `psql`, or `curl` without running `sagad` or writing OCS YAML:

```bash
sagactl verify --probe ./read.sh --act ./change.sh --undo ./revert.sh --ignore-fields updated_at --torture
```

Grade any agent run on residual sandbox state:

```bash
sagactl score --probe ./read.sh --task ./run_agent.sh --ignore-fields updated_at --min-score 100
```

Or wrap ordinary Python functions with zero YAML using `@undoable`:

```python
from sagad import UndoContext, undoable

@undoable(revert=revoke_credit, probe=get_balance, on_leftover="Adjust invoice manually")
def grant_credit(customer_id: str, amount: int): ...

with UndoContext("billing"):
    grant_credit("cus_123", 4500)  # rolls back automatically if a later step raises
```

Or observe live HTTP/MCP traffic non-blockingly first in **Watch-Only Shadow Mode** to find which write endpoints lack verified undo:

```bash
sagad --watch-only --watch-upstream http://localhost:3000 --watch-db sagad-watch.db
sagactl watch report --db sagad-watch.db --since 7d
```

`--act` receives `SAGAD_CALL_KEY` and `SAGAD_PHASE`; `--undo` also receives `SAGAD_ACT_STDOUT`. Works for both **AI-agent tools and non-agent rollbacks** (DB migrations, billing compensations, restore drills, MCP server vetting). Explore the 10-target benchmark suite [`examples/verify-broken-targets/`](examples/verify-broken-targets/), [`examples/support-ops-starter/`](examples/support-ops-starter/), and [`examples/audit-postgres-undo/`](examples/audit-postgres-undo/).

---

## Add to GitHub Actions in 5 Lines

```yaml
- uses: ArulSrivastva/Sagad@v0.3.2
  with:
    manifests: compensators/
    verify-manifest: compensators/stripe/customer_balance_credit.yaml
    input-file: test/sample_input.json
    torture: true
    leftovers-out: reports/leftovers.json
    junit-out: reports/sagad-verify.xml
    comment-on-pr: true
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

For standalone upstream MCP servers without OCS YAML, pass `mcp-url`, `action-tool`, `undo-tool`, and optional `probe-tool`. For zero-YAML shell/REST testing, pass `probe-cmd`, `act-cmd`, `undo-cmd`, and optional `concurrent-act-cmd`. See [`action.yml`](action.yml) for all inputs and outputs.

---

## What `sagactl verify` Crash-Tests

| Fault Phase | What It Proves |
| :--- | :--- |
| `HAPPY_PATH_ROUNDTRIP` | Forward mutation commits and rollback restores exact pre-run state (`COMPENSATED`). |
| `CLIENT_RETRY_DEDUP` | Duplicate forward calls with the same client call key apply at most 1 mutation. |
| `MID_FORWARD_TIMEOUT_UNKNOWN` | Dropped post-write responses enter `UNKNOWN` and fail safe (never falsely skipped). |
| `CONCURRENT_DRIFT_CAS` | Out-of-band target edits trigger `strict_cas` / `dlq_entries` without silent overwrite. |
| `MID_COMPENSATE_CRASH_RECOVERY` | Crashes during rollback recover cleanly via lease reaping with zero double-reversal. |
| `GUARD_OR_GATE_BOUNDARY` | `reversibilityGuard` violations and `irreversible` tools escalate instead of claiming `COMPENSATED`. |
| `LATE_UNDO_REPLAY` | `--torture`: Replays undo after key expiry (`SAGAD_REPLAY_EXPIRED_KEY=1`) to catch double-reversals. |
| `ODD_INPUTS_AND_CHAINS` | `--torture`: Tests `9007199254740993` (`int64` vs `float64`), `0`, `-1`, Unicode/emojis, and seeded LIFO chains. |
| `CONCURRENT_AGENT_SURVIVAL` | `--concurrent-act`: Interleaves Agent B writes to catch blind `S0` snapshot overwrites. |
| `MIDFLIGHT_PERMISSION_REVOKE` | `--torture`: Injects HTTP 401/403 (`SAGAD_SIMULATE_REVOKE_AUTH=1`) to catch silent swallows vs `UNDO_PERMISSION_DENIED` + Leftovers Report. |

Exit codes: `0` (all applicable phases passed), `2` (safety invariant failed + optional `--leftovers-out`), `1` (CLI/config/transport error). Use `--suite examples/verify-suite/suite.yaml --report-out report.md` (with target credentials/mock URLs configured; see [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)) to benchmark multiple APIs in one run. Verified nightly/manually against real `postgres:16`, Stripe Sandbox, and GitHub REST API via [`sandbox-verify.yml`](.github/workflows/sandbox-verify.yml) and [`nightly-verify.yml`](.github/workflows/nightly-verify.yml).

---

## Draft, Verify, Then Proxy

```bash
# 1. Draft conservative, unverified OCS v0.1 manifests from MCP or OpenAPI
sagactl draft --mcp-url https://mcp.example.com/mcp --out ./manifests
#    (or: sagactl draft --openapi ./openapi.yaml --out ./manifests)

# 2. Run the 6-phase verifier and stamp canonical SHA-256 on full pass
sagactl verify --manifest ./manifests/issues_create.yaml --input sample.json --stamp

# 3. Start the fail-closed daemon rejecting unverified or modified write manifests
sagad --manifests ./manifests --require-verified-manifests
```

For full daemon configuration (`undo_preflight`, `undoable_until`, `sagactl tool status|reset`, TLS 1.3, per-approver tokens, audit anchors, Prometheus `/metrics`, `cumulativeLimit`, and quickstarts), see [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

---

## Install Channels

| Channel | Command / Location |
| :--- | :--- |
| Go CLI / Daemon | `go install github.com/ArulSrivastva/Sagad/cmd/sagactl@latest` / `.../cmd/sagad@latest` |
| Python SDK (`sagad`, zero deps) | `pip install sagad` |
| Container Image | `ghcr.io/arulsrivastva/sagad:latest` |
| Release Binaries | [GitHub Releases](https://github.com/ArulSrivastva/Sagad/releases/latest) (Linux/macOS/Windows, amd64/arm64) |

---

## Honest Guarantees & Boundaries

- **HTTP CAS TOCTOU window:** Over HTTP APIs without conditional write headers, `strict_cas` is a read-then-write check and cannot prevent a concurrent write between `preflight` and `forward`/`compensate`. Use PostgreSQL SQL `WHERE` + `RowsAffected == 0` CAS or configure `driftCheck.etagPath` + `driftCheck.ifMatchHeader` (`If-Match` / HTTP `412`).
- **Irreversible actions cannot be undone:** Emails, payouts, and SMS cannot be rolled back; Sagad enforces durable commit gates (`AWAITING_GATE`) and delayed recall outboxes and never claims `COMPENSATED` on exposed side effects.
- **Off-server audit anchoring required against host compromise:** Local HMAC-SHA256 chains detect row tampering, but detecting full DB replacement requires `--audit-anchor-webhook` or `--audit-anchor-file`.
- **More reading:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md), [`docs/architecture.md`](docs/architecture.md), [`docs/ocs-v0.1.md`](docs/ocs-v0.1.md), and [`benchmarks/README.md`](benchmarks/README.md).

---

## Contributing & License

Contributions are welcome via open issues and pull requests. Please comment on an open issue to align on scope before starting work; maintainers focus review on substantive changes described clearly in the PR template. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).

All files in this repository are licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).
