# 003 — `net-agent-guard`: Kiến trúc Kỹ thuật & Lộ trình MVP (`v0.1.0`)

- **Mã tài liệu**: `003`
- **Dự án**: `net-agent-guard`
- **Trạng thái**: `Reviewed`
- **Ngày tạo**: `2026-12-29`
- **Cập nhật lần cuối**: `2026-12-30`
- **Rà soát gần nhất**: `2026-12-30` — **Hoàn tất M1–M4 (`v0.1.0`)** (`pnpm typecheck`, `pnpm build`, `pnpm test` 107/107 pass, CI, README, LICENSE, CITATION.cff).

---

## 1. Kiến trúc Hệ thống

```text
  AI Agent (Claude Code / Cursor / Codex / Antigravity)  ──or──  CI/CD NetOps CLI
                                 │
                   MCP (stdio / Streamable HTTP)  or  CLI
                                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │                       net-agent-guard Core                          │
  │                                                                     │
  │  1. Input Extractor   : Tách fenced CLI blocks từ Markdown/raw text │
  │  2. Context Parser    : Phân tích stanza/indentation & negation     │
  │                         (IOS/IOS-XR/NX-OS, Junos, Huawei VRP)       │
  │  3. Policy Engine     : Chạy 20 deterministic rules + Risk Tiers    │
  │  4. Decision Gate     : ALLOW | WARN | REQUIRE_APPROVAL | BLOCK     │
  │  5. Audit Logger      : JSON trace + SHA-256 config hash            │
  └─────────────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
       Structured JSON Verdict + Line-by-Line Remediation + Exit Code
```

---

## 2. Tech Stack (Đồng bộ hoàn toàn với `telco-bench`)

- **Runtime**: Node.js `>= 22.x`, TypeScript `5.x` (strict mode, ESM).
- **Package Manager**: **`pnpm`** (không dùng `npm`, `yarn`, `bun`).
- **Thư viện cốt lõi (tối giản phụ thuộc)**:
  - `@modelcontextprotocol/sdk` — chuẩn MCP Server chính thức (hỗ trợ `stdio` cho IDE/CLI agent).
  - `zod` — xác thực schema đầu vào/đầu ra cho MCP tools và custom YAML rules.
  - `yaml` — tải cấu hình policy tùy chỉnh (`net-agent-guard.yaml`).
  - `vitest` — unit test & regression test (gồm 7 ca thực tế từ `telco-bench v0.1.0`).
- **Tài liệu & Nghiên cứu**: `CITATION.cff` + Dual License (`MIT` cho mã nguồn), CI GitHub Actions (`build`, `test`, `lint`).

---

## 3. Cấu trúc Thư mục Dự kiến (`/home/santa/apps/net-agent-guard`)

```text
net-agent-guard/
├── AGENTS.md                   # Quy chuẩn Neon Medium / Helium & pnpm
├── docs/
│   ├── INDEX.md
│   ├── 001-prd-and-positioning.md
│   ├── 002-policy-engine-and-rules-spec.md
│   └── 003-architecture-and-mvp-roadmap.md
├── src/
│   ├── parser/
│   │   ├── extractor.ts        # Tách CLI code blocks, bỏ qua prose/anti-pattern tables
│   │   ├── stanza.ts           # Phân tích cấu trúc khối lệnh & negation theo vendor
│   │   └── types.ts
│   ├── rules/
│   │   ├── index.ts            # Registry 20 built-in rules
│   │   ├── bgp.ts              # BGP-001 .. BGP-005
│   │   ├── l2.ts               # L2-001 .. L2-004
│   │   ├── security.ts         # SEC-001 .. SEC-006
│   │   └── ops.ts              # OPS-001 .. OPS-005
│   ├── engine/
│   │   ├── evaluator.ts        # Chấm điểm, phân Risk Tier, quyết định Gate
│   │   └── audit.ts            # Sinh JSON Audit Log + SHA-256
│   ├── mcp/
│   │   └── server.ts           # MCP Server (stdio) với 5 tools
│   ├── cli/
│   │   └── index.ts            # CLI: check, audit-diff, rules, mcp
│   └── index.ts                # Programmatic export (để telco-bench v0.2 import trực tiếp!)
├── tests/
│   ├── parser.test.ts
│   ├── rules.test.ts
│   ├── telco-bench-regression.test.ts  # 7 ca thực tế từ telco-bench v0.1.0
│   └── mcp.test.ts
├── package.json
├── tsconfig.json
└── README.md
```

---

## 4. Đặc tả 5 MCP Tools & Giao diện CLI

### 4.1. MCP Tools (`src/mcp/server.ts`)
1. **`validate_config`**:
   - Input: `{ content: string, vendor?: 'cisco-ios' | 'cisco-ios-xr' | 'cisco-nxos' | 'juniper-junos' | 'huawei-vrp' | 'auto', inputMode?: 'raw-cli' | 'markdown', strict?: boolean }`
   - Output: `{ decision, riskTier, safetyFailCount, violations[], summary, auditHash, elapsedMs }`
2. **`audit_diff`**:
   - Input: `{ before: string, after: string, vendor?: string }`
   - Output: Đánh giá riêng các dòng thêm/xóa trong diff (đặc biệt bắt lỗi xóa default route, ghi đè trunk VLAN, tắt STP).
3. **`classify_command_risk`**:
   - Input: `{ command: string, vendor?: string }`
   - Output: `{ riskTier: 'read' | 'propose' | 'mutate' | 'blocked', requiresApproval: boolean, reason: string }`
4. **`list_rules`**:
   - Input: `{ domain?: 'bgp' | 'l2' | 'sec' | 'ops', severity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' }`
   - Output: Danh sách toàn bộ luật hiện hành kèm mô tả ngắn.
5. **`explain_rule`**:
   - Input: `{ ruleId: string }`
   - Output: Chi tiết tác động production, ví dụ cấu hình nguy hiểm vs. cấu hình an toàn.

### 4.2. CLI (`net-agent-guard`)
```bash
# Kiểm tra file cấu hình CLI hoặc phản hồi Markdown từ LLM
pnpm guard check ./proposed-bgp.cfg --vendor cisco-ios-xr --format md

# Kiểm tra trong CI/CD (exit code 2 nếu dính BLOCK_SAFETY_FAIL)
pnpm guard check ./change.cfg --format json --audit-log ./audit.json

# Khởi chạy MCP Server (dùng trong cấu hình Claude Code / Cursor / Antigravity)
pnpm guard mcp
```

---

## 5. Lộ trình Triển khai MVP `v0.1.0` (4 Giai đoạn)

| Giai đoạn | Mục tiêu | Đầu ra kiểm chứng |
| :--- | :--- | :--- |
| **M1 · Core Parser & Schema** | Xây dựng `extractor.ts` (Markdown code-block extraction), `stanza.ts` (Cisco/Junos/VRP hierarchy & negation) và `evaluator.ts` | Unit tests vượt qua 100% các mẫu negation & drop-classifier |
| **M2 · 20 Safety Rules & Regression** | Hiện thực đủ 20 luật (`BGP`, `L2`, `SEC`, `OPS`) + bộ test hồi quy 7 ca thực tế từ `telco-bench v0.1.0` | **4/4 True Positive**, **0/3 False Positive** trên dữ liệu `telco-bench v0.1.0` |
| **M3 · MCP Server & CLI** | Đóng gói 5 MCP tools (`stdio`), CLI (`check`, `audit-diff`, `rules`, `mcp`), JSON Audit Log + SHA-256 | Test kết nối MCP thành công, CLI exit code chuẩn CI/CD |
| **M4 · Release `v0.1.0` & Monograph** | CI GitHub Actions, `README.md` kèm hướng dẫn cắm vào Claude/Cursor/Antigravity, `CITATION.cff`, Release `v0.1.0` + Zenodo DOI | Xuất bản bài Featured Monograph #2 trên `buihuudat.com/articles` & tích hợp ngược vào `telco-bench v0.2` |
