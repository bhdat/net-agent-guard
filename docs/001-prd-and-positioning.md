# 001 — `net-agent-guard`: Định vị Sản phẩm & Chiến lược Flagship #2 (OPC)

- **Mã tài liệu**: `001`
- **Dự án**: `net-agent-guard` (`github.com/bhdat/net-agent-guard`, Zenodo DOI `10.5281/zenodo.25832584`)
- **Trạng thái**: `Reviewed`
- **Ngày tạo**: `2026-12-29`
- **Cập nhật lần cuối**: `2026-12-30`
- **Rà soát gần nhất**: `2026-12-30` — Hoàn tất MVP `v0.1.0` (107/107 tests, 4/4 TP, 0/3 FP).
- **Chỉ mục**: [INDEX.md](./INDEX.md)

---

## 1. Tóm tắt Điều hành (Executive Summary)

**`net-agent-guard`** là một **MCP Server & Deterministic Security Guardrail** mã nguồn mở dành cho **NetOps AI Agents** (Claude Code, Cursor, Codex, Antigravity và các agent tự hành). Nó đóng vai trò lớp kiểm chứng tĩnh xác định (static verification & policy gate) đứng giữa LLM và hạ tầng mạng (Cisco IOS/IOS-XR/NX-OS, Juniper Junos, Huawei VRP), tự động chặn các cấu hình gây sập mạng hoặc mở lỗ hổng bảo mật (`SAFETY_FAIL`) trước khi bất kỳ lệnh nào được đề xuất hoặc đẩy xuống thiết bị thật.

### Mạch chiến lược: Cặp bài trùng `Measure → Defend`
1. **Flagship #1 — `telco-bench` (*Measure*)**: Đã chứng minh bằng dữ liệu thực nghiệm trên 5 model open-weight (`v0.1.0`, Zenodo DOI `10.5281/zenodo.25736686`) rằng ngay cả các LLM đạt điểm tổng **>91%** vẫn sinh ra các lỗi CLI chí mạng ngoài production (`bpdufilter enable` trên access port, lỗi phủ định kép eBGP prefix-list/route-map gây blackhole toàn bộ peer, dòng `permit ip any any` thả lỏng trong CoPP ACL).
2. **Flagship #2 — `net-agent-guard` (*Defend*)**: Giải pháp kỹ thuật trực tiếp chặn đứng những lỗi đó bằng **bộ phân tích cấu hình tĩnh hiểu ngữ cảnh khối lệnh & phủ định (block- & negation-aware)**, cung cấp dưới dạng **Model Context Protocol (MCP) Server** và **CLI**.

> **Lợi ích kép (Synergy)**: Lõi engine kiểm chứng cấu hình của `net-agent-guard` cũng sẽ giải quyết triệt để 3 dương tính giả (false positives) đã ghi nhận trong báo cáo `telco-bench v0.1.0`, trở thành bộ chấm tĩnh thế hệ mới cho `telco-bench v0.2`.

---

## 2. Vấn đề Cốt lõi & Nỗi đau Thị trường

| Nỗi đau thực tế | Nguyên nhân gốc | Giải pháp của `net-agent-guard` |
| :--- | :--- | :--- |
| Kỹ sư NetOps/NOC không dám cho AI Agent sinh cấu hình trực tiếp | LLM mang tính xác suất; một dòng CLI ảo giác có thể gây broadcast storm hoặc mất định tuyến toàn vùng | Lớp kiểm chứng xác định **zero-LLM** chạy trong <50ms, phân loại rõ `ALLOW / WARN / REQUIRE_APPROVAL / BLOCK` |
| Regex đơn giản gây nhiều báo động giả (false positive) | Khớp chuỗi thô không phân biệt câu giải thích (prose), lệnh tắt (`no ...`), hay ACL drop-classifier | **Block-scoped & Negation-aware Parser** chỉ quét khối cấu hình CLI hợp lệ và hiểu ngữ cảnh phủ định/hành động |
| Thiếu tiêu chuẩn phân quyền & audit khi Agent gọi tool qua MCP | MCP cho phép Agent gọi tool rất nhanh nhưng thiếu phân tầng rủi ro (`read` vs `propose` vs `mutate`) | Cơ chế **Risk-Tier Policy Gate** + **Audit Log JSON có mã băm SHA-256** cho từng phiên kiểm tra |
| Đa hãng thiết bị (Multi-vendor) phức tạp | Mạng nhà mạng & doanh nghiệp vận hành đồng thời Cisco IOS/IOS-XR/NX-OS, Junos, Huawei VRP | Bộ luật chuẩn hóa theo `vendor` + rule pack mở rộng được bằng YAML |

---

## 3. Đối tượng Sử dụng (Target Personas)

1. **Network / NetOps / NOC Engineers**: Cắm `net-agent-guard` vào IDE hoặc AI coding agent (Claude Code, Cursor, Antigravity) qua MCP để tự động kiểm tra mọi đoạn cấu hình CLI trước khi đưa vào cửa sổ bảo trì (MOP / change window).
2. **Telecom & Infrastructure Security Architects**: Dùng chế độ CLI trong CI/CD (GitOps/NetOps pipeline) để chặn cấu hình vi phạm chính sách bảo mật (RPKI/ROV, CoPP, SNMP, BGP perimeter) ngay ở bước Pull Request.
3. **AI Agent & Evaluation Engineers**: Tái sử dụng package lõi làm deterministic guardrail cho các hệ thống AIOps hoặc tích hợp vào bộ benchmark (`telco-bench v0.2`).

---

## 4. Định vị OPC & Chiến lược Nội dung

- **Giấy phép (Open-Core thân thiện cộng đồng)**:
  - **Core Engine + MCP Server + 20+ Carrier Safety Rules (`v0.1`)**: Mã nguồn mở hoàn toàn theo giấy phép **MIT**.
  - **Tiềm năng thương mại hóa OPC (về sau)**: Enterprise Policy Packs (chuẩn hóa compliance nội bộ nhà mạng, tích hợp Batfish/YANG live lab, SIEM webhook, tư vấn kiến trúc AI Guardrails).
- **Chất liệu cho `buihuudat.com/articles` (Flywheel)**:
  - Bài Featured Monograph #2: *"Building Deterministic MCP Guardrails for NetOps AI Agents: Stopping `SAFETY_FAIL` Before Production"* — tái chạy toàn bộ 250 câu trả lời từ `telco-bench v0.1.0` qua `net-agent-guard` để chứng minh tỷ lệ **bắt 100% lỗi thật (4/4) và giảm dương tính giả xuống 0% (0/3)**!
  - Bài Deep Dive kỹ thuật về phân tách *Reasoning vs. Authorization* trong hệ thống AI vận hành hạ tầng trọng yếu.

---

## 5. Ranh giới Phạm vi `v0.1.0` (Non-Goals để giữ MVP sắc gọn)

- **KHÔNG** kết nối SSH/NETCONF trực tiếp tới thiết bị mạng thật trong `v0.1.0` (thuần tĩnh 100%, zero blast radius).
- **KHÔNG** gọi LLM bên trong policy engine (100% deterministic, chạy offline, <50ms/lần kiểm tra).
- **KHÔNG** thay thế Batfish (mô phỏng toàn bộ bảng định tuyến data-plane); `net-agent-guard` là lớp **fast static safety gate** đứng trước Batfish/dry-run.
