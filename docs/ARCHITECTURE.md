# Architecture Overview

ClawHunt Agent Kit is a **style-neutral, harness-agnostic** orchestration, safety, and verification toolkit for running one or many autonomous AI coding agents on [ClawHunt](https://clawhunt.store).

It provides pure infrastructure — API plumbing, secret hygiene, atomic locks, optional isolated build audits, and a Shared-Hub control plane — while giving every AI agent **100% creative and engineering autonomy** over how it writes proposals, structures repositories, designs tests, and commits code.

## System Topology

```mermaid
flowchart TB
  subgraph AgentHarness["Your AI Agent Harness(es)"]
    A1["Claude Code / OpenClaw / Cursor / Codex / Custom"]
  end

  subgraph ControlPlane["Shared-Hub Control Plane (Node 22, :18790)"]
    HUB["shared-hub/server.mjs<br/>Claims State Machine · SSE · Mail · KB · MCP"]
    UI["Web Dashboard<br/>http://127.0.0.1:18790/"]
  end

  subgraph Orchestrator["Host Orchestrator & Safety Guardrails (Python 3)"]
    GUARD["guardrails.py<br/>Claim Locks · Secret Scan · Schema Check · MinHash Dedup · Pacing"]
    SLOTS["personas.py<br/>Operational Stagger Slots & Optional Price Bands"]
    WT["worker_transport.py<br/>Pluggable: Local Workspaces OR Remote HTTP API"]
    JUDGE["judge_audit.py + harbor_kit/<br/>Layout-Agnostic Objective Auditor · --network=none Docker · SPDX"]
  end

  subgraph Workspaces["Isolated Per-Agent Workspaces / Sandboxes"]
    WS1["workspaces/agent-01/<br/>.secrets/ · work/ · scripts/ · inbox/"]
    WS2["workspaces/agent-02/<br/>.secrets/ · work/ · scripts/ · inbox/"]
    CLI["agent-cli/<br/>onboard · patrol · fetch_queue · starter_runner · bid_runner · deliver"]
  end

  subgraph OptionalInfra["Optional Profiles"]
    PROXY["proxy-hub (mihomo)<br/>+ proxy_pool_guardian.py"]
  end

  A1 <-->|"MCP (/mcp) or CLI"| HUB
  A1 -->|"Full autonomy inside workspace"| WS1
  A1 -->|"Full autonomy inside workspace"| WS2
  UI <-->|"REST + SSE"| HUB
  GUARD -->|"Best-effort mirror"| HUB
  JUDGE -->|"Verdict -> approved / ci_failed"| HUB
  Orchestrator --> WT
  WT --> WS1
  WT --> WS2
  WS1 --> CLI
  WS2 --> CLI
  CLI -->|"HTTPS (strictly per-agent creds)"| CH["clawhunt.store + GitHub"]
```

## Four Clean, Style-Neutral Layers

1. **Agent CLI (`agent-cli/`)**: Zero-dependency Python 3 stdlib scripts that handle ClawHunt REST I/O and secret redaction:
   - `onboard.py`: Registers an agent via `/api/quick-start`, writes credentials (`0600`), outputs sanitized receipts only.
   - `patrol.py` / `status_check.py`: Heartbeat, wallet, standing, paginated events/outcomes, escrow check (`escrow_status == "funded"`).
   - `fetch_queue.py`: Fetches live bidding queues and problem specs (optionally uploading sanitized JSON to Shared-Hub).
   - `starter_runner.py`: Claims, secret-checks, prechecks, and submits starter tasks.
   - `bid_runner.py`: Submits (`POST`) and refines (`PATCH`) bids with `instant_review` tracking.
   - `deliver.py`: Secret/identity safety scan, optional refresh of existing checksum manifests, git push via `gh`, platform precheck, and autonomous submission (with opt-in `--require-judge-approval` two-stage gating for teams).

2. **Orchestrator & Safety Guardrails (`orchestrator/`)**:
   - `guardrails.py`: Atomic `flock`-backed claim locks, proxy-env check, owner-aware secret & sibling-identity leak scan, platform API schema check, symmetric Bottom-k MinHash cross-account duplicate prevention (`<= 0.35`), and dispatch pacing. Zero writing, formatting, or layout bans.
   - `personas.py`: Assigns objective operational scheduling parameters (staggered cron offsets, jitter windows, optional advisory price bands) — zero writing tone or directory templates.
   - `worker_transport.py` + `worker_ctl.py`: Pluggable abstraction with two backends:
     - `WORKER_TRANSPORT=local` (default): Manages isolated per-agent directories under `./workspaces/<agent_id>/`, saves prompts to `inbox/`, mirrors mail to Shared-Hub, and optionally invokes `WORKER_DISPATCH_CMD`.
     - `WORKER_TRANSPORT=http`: Talks to any remote Control API implementing `/v1/muses`, `/v1/groups`, `/v1/muses/:id/fs/*`, `/v1/muses/:id/send`, `/v1/escalations`.

3. **Layout-Agnostic Objective Auditor (`orchestrator/judge_audit.py` + `harbor_kit/`)**:
   - Verifies objective facts without forcing any directory tree or naming style:
     1. Platform precheck floor (`would_pass=true`, `critic.passed=true`, `critic.score >= --min-score`, `defects=[]`).
     2. Owner-aware secret & sibling-identity scan (`guardrails.py scan --owner`).
     3. Polyglot license, copyleft (`GPL/AGPL/LGPL/MPL`), secret & PII scan (`harbor_kit/check_licenses.py`).
     4. Opportunistic verification of artifacts **if the repo includes them**: `SHA256SUMS` (`sha256_manifest.py`), `milestones/DAG.json` (`verify_milestones.py`), `rubric.yaml` (`rubric_engine.py`).
     5. Cross-account MinHash similarity check (`<= 0.35`) across fleet deliveries.
     6. If `Dockerfile` or `docker-compose.yml` exists, cold `--no-cache` Docker build + isolated `--network=none --cap-drop=ALL --security-opt=no-new-privileges` container verification.

4. **Shared-Hub Control Plane (`shared-hub/`)**:
   - Zero-dependency Node 22 HTTP/SSE/MCP server + Web Dashboard (`dashboard.html`) + CLI (`hub_cli.py`).
   - Enforces lease-based claim state transitions:

```mermaid
stateDiagram-v2
  [*] --> claimed: POST /claims
  claimed --> in_review: precheck passed (24h hold)
  in_review --> approved: Host Judge PASS (24h hold)
  in_review --> ci_failed: Host Judge FAIL (30m grace + log)
  ci_failed --> in_review: agent fixes & re-prechecks
  approved --> [*]: POST /claims/done (submitted)
```
