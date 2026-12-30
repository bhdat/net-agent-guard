# Chỉ mục Tài liệu Thiết kế (`docs/INDEX.md`)

Tất cả tài liệu thiết kế của dự án **`net-agent-guard`** được quản lý và đánh chỉ mục tại đây theo quy định trong [AGENTS.md](../AGENTS.md).

## Quy ước trạng thái

- `Draft`: Đang soạn thảo / chờ người dùng xác nhận.
- `Approved`: Đã thống nhất, sẵn sàng để **Helium** triển khai code.
- `In Progress`: Đang được triển khai.
- `Reviewed`: Đã rà soát kiểm tra (code, build, test, đối chiếu thiết kế).

## Danh sách tài liệu

| Mã | Tài liệu | Liên kết | Trạng thái | Cập nhật lần cuối | Rà soát lần cuối | Ghi chú |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `001` | Định vị Sản phẩm & Chiến lược Flagship #2 (OPC) | [001-prd-and-positioning.md](./001-prd-and-positioning.md) | `Approved` | 2026-12-29 | — | MCP Server & Deterministic Guardrail chặn `SAFETY_FAIL` cho NetOps AI Agents (cặp bài trùng `Measure → Defend` với `telco-bench`) |
| `002` | Đặc tả Policy Engine & Bộ Luật An toàn (`v0.1`) | [002-policy-engine-and-rules-spec.md](./002-policy-engine-and-rules-spec.md) | `Approved` | 2026-12-29 | — | Block- & Negation-Aware Parser + 20 luật xác định (BGP, L2/EVPN, SEC/CoPP, OPS) + bộ test hồi quy 7 ca `telco-bench v0.1.0` |
| `003` | Kiến trúc Kỹ thuật & Lộ trình MVP (`v0.1.0`) | [003-architecture-and-mvp-roadmap.md](./003-architecture-and-mvp-roadmap.md) | `Approved` | 2026-12-29 | — | TypeScript/Node 22/`pnpm`, `@modelcontextprotocol/sdk` (5 MCP tools), CLI (`check`, `audit-diff`, `mcp`), JSON Audit Log & lộ trình 4 mốc |
