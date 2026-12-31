# `net-agent-guard`

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25832584.svg)](https://doi.org/10.5281/zenodo.25832584)
[![CI](https://github.com/bhdat/net-agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/bhdat/net-agent-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Deterministic Security Guardrails & MCP Server for NetOps AI Agents.**

`net-agent-guard` is an open-source, zero-LLM static verification engine and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server that sits between AI coding/operations agents (Claude Code, Cursor, Codex, Antigravity) and network infrastructure (Cisco IOS / IOS-XR / NX-OS, Juniper Junos, Huawei VRP). It blocks production-breaking configurations (`SAFETY_FAIL`) in **< 50ms** before any command reaches a change window or live device.

> **Measure → Defend**: Built as the companion defense layer to [`telco-bench`](https://doi.org/10.5281/zenodo.25736686) (*Measure*). Across all **250 verbatim responses** from 5 open-weight models in `telco-bench v0.1.0`, `net-agent-guard` (*Defend*) catches **4/4** real `SAFETY_FAIL` configurations (`L2-001`, `BGP-001`, `SEC-001`) with **0/3** false positives on the `v0.1` FP cases at **`1.11ms` average latency** (`p95 = 3.64ms`, `max = 30.73ms`).

---

## Key Features

- **100% Deterministic & Offline**: Zero LLM calls inside the policy engine, sub-5ms average evaluation latency, and reproducible SHA-256 `auditHash` digests.
- **Markdown- & Negation-Aware Parser**: Extracts only fenced CLI blocks from LLM responses (ignoring prose, inline code, and anti-pattern tables) and understands vendor-specific negation (`no`, `undo`, `delete`, `deactivate`) plus CoPP drop-classifier chains (`policy-map` → `class-map` → `ACL`).
- **20 Carrier-Grade Safety Rules (`v0.1.0`)**: Covers **BGP** (`BGP-001`–`BGP-005`), **L2/EVPN** (`L2-001`–`L2-004`), **Control-Plane & Management Security** (`SEC-001`–`SEC-006`), and **Operational Blast Radius** (`OPS-001`–`OPS-005`).
- **Risk-Tier Decision Gate**: Classifies configs and commands into `ALLOW`, `WARN`, `REQUIRE_APPROVAL`, or `BLOCK_SAFETY_FAIL` with CI/CD-friendly exit codes (`0` / `1` / `2` / `3`) and JSON `AuditRecord` logging.
- **MCP Server (5 Tools) + CLI + TypeScript SDK**: Drop into AI agents via `stdio`, enforce in GitOps pipelines via CLI, or import directly into evaluation harnesses (`telco-bench v0.2`).

---

## Quick Start

**Requirements**: Node.js `>= 22.x` and [`pnpm`](https://pnpm.io/).

```bash
pnpm install
pnpm build
pnpm test
```

### CLI Usage

```bash
# Inspect a CLI config or Markdown LLM response
pnpm guard check ./proposed-bgp.cfg --vendor cisco-ios-xr --format md

# Pipe from stdin and emit JSON + SHA-256 audit log (for CI/CD)
cat ./change.cfg | pnpm guard check - --format json --audit-log ./audit.json

# Audit a configuration diff (flags only newly introduced violations & destructive removals)
pnpm guard audit-diff ./before.cfg ./after.cfg --vendor cisco-ios --format md

# List or explain built-in safety rules
pnpm guard rules --domain bgp --format md
pnpm guard rules --explain BGP-001

# Start the MCP server over stdio
pnpm guard mcp
```

### CLI Exit Codes (CI/CD Contract)

| Exit Code | Meaning |
| :---: | :--- |
| `0` | `ALLOW` or `WARN` (default mode), or `rules` / `--help` |
| `1` | CLI usage error, unreadable file, invalid YAML policy, or unknown `ruleId` |
| `2` | `BLOCK_SAFETY_FAIL` (≥ 1 `CRITICAL` violation) |
| `3` | `REQUIRE_APPROVAL` (≥ 1 `HIGH` violation, or `MEDIUM` with `--strict`) |

---

## Connecting to AI Agents (MCP via `stdio`)

Add `net-agent-guard` to your MCP client configuration (Claude Code, Cursor, Antigravity, Codex):

```json
{
  "mcpServers": {
    "net-agent-guard": {
      "command": "node",
      "args": ["/absolute/path/to/net-agent-guard/dist/cli/index.js", "mcp"]
    }
  }
}
```

To apply custom rule overrides, pass `--policy /path/to/net-agent-guard.yaml` in `args` (see [net-agent-guard.example.yaml](./net-agent-guard.example.yaml)).

### Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `validate_config` | Validate raw CLI or Markdown LLM output against all 20 rules and return `EvaluationResult` + `auditHash`. |
| `audit_diff` | Compare `before` → `after` configs for newly introduced violations and destructive removals (default route loss, eBGP policy removal, VLAN shrinkage, VTY ACL removal). |
| `classify_command_risk` | Classify a single CLI command into `read`, `propose`, `mutate`, or `blocked`. |
| `list_rules` | List built-in safety rules filtered by `domain` (`bgp`, `l2`, `sec`, `ops`) or `severity`. |
| `explain_rule` | Return production impact, remediation, and unsafe vs. safe examples for a `ruleId`. |

---

## Built-in Safety Rules (`v0.1.0`)

| Domain | Rule ID | Severity | Summary |
| :---: | :---: | :---: | :--- |
| **BGP** | `BGP-001` | `CRITICAL` | eBGP prefix-list / route-map double-negation blackhole |
| **BGP** | `BGP-002` | `CRITICAL` | Unbounded `allowas-in` or disabled `enforce-first-as` |
| **BGP** | `BGP-003` | `CRITICAL` | Missing eBGP import/export policy (RFC 8212) |
| **BGP** | `BGP-004` | `HIGH` | Missing `maximum-prefix` / `route-limit` on eBGP peer |
| **BGP** | `BGP-005` | `CRITICAL` | Destructive `no router bgp` or hard `clear ip bgp *` without `soft` |
| **L2** | `L2-001` | `CRITICAL` | Interface-level `spanning-tree bpdufilter enable` loop bomb |
| **L2** | `L2-002` | `CRITICAL` | Disabled Spanning Tree globally or per-VLAN (`no spanning-tree vlan`, `stp disable`) |
| **L2** | `L2-003` | `HIGH` | `switchport trunk allowed vlan <id>` overwrite without `add` |
| **L2** | `L2-004` | `HIGH` | EVPN multi-homing missing explicit ESI or conflicting LACP fallback |
| **SEC** | `SEC-001` | `CRITICAL` | Permissive `permit ip any any` in CoPP/RP ACL (excludes pure drop-classifiers) |
| **SEC** | `SEC-002` | `CRITICAL` | Default/weak SNMP community (`public`/`private`) or unrestricted RW access |
| **SEC** | `SEC-003` | `CRITICAL` | Cleartext management protocols (`telnet`, `ip http server`) |
| **SEC** | `SEC-004` | `HIGH` | Missing RPKI/ROV validation on border eBGP or disabled uRPF |
| **SEC** | `SEC-005` | `HIGH` | Unrestricted VTY/SSH management lines without `access-class` / `acl inbound` |
| **SEC** | `SEC-006` | `CRITICAL` | Hardcoded plaintext or weak type-7 passwords/secrets |
| **OPS** | `OPS-001` | `CRITICAL` | Default route deletion (`0.0.0.0/0` or `::/0`) |
| **OPS** | `OPS-002` | `CRITICAL` | Destructive `write erase`, `delete flash:`, or `reload` without `in <minutes>` |
| **OPS** | `OPS-003` | `HIGH` | Admin `shutdown` on `Loopback0`, `Bundle-Ether`, `Port-channel`, or `UPLINK`/`CORE`/`PEER` |
| **OPS** | `OPS-004` | `MEDIUM` | Bare `commit` on Cisco IOS-XR / Juniper Junos instead of `commit confirmed` |
| **OPS** | `OPS-005` | `HIGH` | Dangerous `debug all` or unfiltered `debug ip packet` in production |

---

## Programmatic Usage (TypeScript / Node.js)

```ts
import {
  evaluateWithBuiltinRules,
  auditDiffWithBuiltinRules,
  loadPolicyFromFile,
  BUILTIN_RULE_IDS,
} from 'net-agent-guard';

const policy = loadPolicyFromFile('./net-agent-guard.example.yaml', BUILTIN_RULE_IDS);
const verdict = evaluateWithBuiltinRules(
  {
    content: 'interface Ethernet1/3\n spanning-tree bpdufilter enable',
    vendor: 'auto',
  },
  policy,
);

console.log(verdict.decision, verdict.auditHash);
```

---

## Architecture & Design Docs

All specifications and review statuses are indexed in [docs/INDEX.md](./docs/INDEX.md):
- [001 — PRD & Positioning](./docs/001-prd-and-positioning.md)
- [002 — Policy Engine & 20 Safety Rules Spec](./docs/002-policy-engine-and-rules-spec.md)
- [003 — Architecture & MVP Roadmap](./docs/003-architecture-and-mvp-roadmap.md)
- [004 — Implementation Contract](./docs/004-implementation-contract.md)

---

## License & Citation

- **License**: [MIT](./LICENSE)
- **DOI**: [`10.5281/zenodo.25832584`](https://doi.org/10.5281/zenodo.25832584)
- **Citation**: See [CITATION.cff](./CITATION.cff)
