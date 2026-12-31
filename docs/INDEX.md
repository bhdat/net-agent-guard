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
| `001` | Định vị Sản phẩm & Chiến lược Flagship #2 (OPC) | [001-prd-and-positioning.md](./001-prd-and-positioning.md) | `Reviewed` | 2026-12-31 | 2026-12-31 | MVP `v0.1.0` hoàn tất đúng phạm vi zero-LLM/static; Zenodo DOI `10.5281/zenodo.25832584`, `README.md`, `LICENSE` (MIT), `CITATION.cff` sẵn sàng |
| `002` | Đặc tả Policy Engine & Bộ Luật An toàn (`v0.1`) | [002-policy-engine-and-rules-spec.md](./002-policy-engine-and-rules-spec.md) | `Reviewed` | 2026-12-30 | 2026-12-30 | Đủ 20 luật (BGP/L2/SEC/OPS) + 46 rule tests + 7 fixture `verbatim` `telco-bench v0.1.0` (4/4 TP, 0/3 FP; quét 250 ca avg `1.11ms`, p95 `3.64ms`) |
| `003` | Kiến trúc Kỹ thuật & Lộ trình MVP (`v0.1.0`) | [003-architecture-and-mvp-roadmap.md](./003-architecture-and-mvp-roadmap.md) | `Reviewed` | 2026-12-30 | 2026-12-30 | Hoàn tất M1–M4 (`pnpm typecheck/build/test` 109/109 pass, 5 MCP tools, CLI, CI GitHub Actions, `README.md`, `LICENSE`, `CITATION.cff`) |
| `004` | Implementation Contract & Chi tiết Kỹ thuật (`v0.1.0`) | [004-implementation-contract.md](./004-implementation-contract.md) | `Reviewed` | 2026-12-30 | 2026-12-30 | Toàn bộ contract (parser, Decision Gate, exit codes `0/1/2/3`, YAML override, `audit_diff`, 7 fixture `verbatim` `telco-bench`) đã triển khai & pass 109/109 tests |
