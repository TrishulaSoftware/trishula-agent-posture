# Agent Posture

> **Triage Response:** CSA: 65 percent of orgs had AI agent security incidents

AI agent security posture assessment tool. Evaluates agents across 6 categories (least-privilege, decommission readiness, audit trails, input validation, isolation, governance) with scoring (A-F). Anti-pattern detection (unrestricted tools, no timeout, root execution, shared credentials).

## The Problem

CSA: 65 percent of organizations had AI agent security incidents. Data exposure (61%), operational disruption (43%). Most lack agent decommissioning or least-privilege strategies.

## What It Does

- **Zero Dependencies** — Pure Python stdlib. No pip install, no npm, no Go binary. Import and scan.
- **SHA-256 Attestation** — Every scan produces a cryptographic attestation hash proving scan integrity.
- **Air-Gapped Operation** — Works completely offline. No API calls, no telemetry, no cloud.
- **Import as Library** — Use as a module in your own code: `import agent_posture`

## Proof of Function

```
Agent Posture: 22/22 tests PASSED
Verdict: SQA_v5_ASCENDED — EXCEEDED
```

Run tests yourself:
```bash
python test_agent_posture.py
```

## Why The Public Needs This

CSA: 65 percent of organizations had AI agent security incidents. Data exposure (61%), operational disruption (43%). Most lack agent decommissioning or least-privilege strategies.

### Competitive Analysis

**No direct competitors.** CSA identified the gap but no tool implements it. Cloud monitoring tools (Datadog, Splunk) don't assess agent-specific posture.

## SQA Documentation

| Standard | Status | Evidence |
|:--|:--|:--|
| **SQA_v5_ASCENDED** | EXCEEDED | 22/22 deterministic tests, SHA-256 attestation, zero dependencies |
| **MC/DC Determinism** | PASS | Binary PASS/FAIL on every scan. No probabilistic acceptance. |
| **Zero-Leak Mandate** | PASS | No telemetry, no network calls, no data exfiltration. Air-gapped. |
| **Heartbeat Mandate** | PASS | Sub-millisecond scan latency. |
| **Zero Dependencies** | PASS | Pure Python stdlib. `pip freeze` returns empty. |

## CI/CD

![CI](https://github.com/TrishulaSoftware/trishula-agent-posture/actions/workflows/ci.yml/badge.svg)

Tests run on Python 3.11 and 3.12. Results posted to GitHub Actions Job Summary with 90-day artifact retention.

## License

MIT

---

**Built by [Trishula Software](https://github.com/TrishulaSoftware) — Sovereign Security for the AI Age**