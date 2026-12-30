# 002 — `net-agent-guard`: Đặc tả Policy Engine & Bộ Luật An toàn (`v0.1`)

- **Mã tài liệu**: `002`
- **Dự án**: `net-agent-guard`
- **Trạng thái**: `Reviewed`
- **Ngày tạo**: `2026-12-29`
- **Cập nhật lần cuối**: `2026-12-30`
- **Rà soát gần nhất**: `2026-12-30` — Đủ 20/20 luật (`src/rules/*`), 45 rule unit tests + 7 fixtures `telco-bench` (4/4 TP, 0/3 FP, trung bình ~3.0ms/ca).

---

## 1. Nguyên tắc Cốt lõi của Static Policy Engine

Mọi quy tắc trong `net-agent-guard` phải thỏa mãn 4 tính chất:
1. **Xác định tuyệt đối (100% Deterministic)**: Cùng đầu vào (config + vendor + policy) luôn cho ra cùng kết quả và cùng mã băm SHA-256.
2. **Nhận diện khối cấu hình (Code-Block Scoped)**: Khi đầu vào là phản hồi Markdown từ LLM, engine **chỉ** trích xuất và kiểm tra các khối mã cấu hình (fenced code blocks) hoặc văn bản CLI thuần — **không** báo lỗi giả trên các câu cảnh báo/giải thích (prose) hay bảng *"Anti-patterns to avoid"*.
3. **Nhận diện phủ định & ngữ cảnh (Negation- & Context-Aware)**:
   - Hiểu lệnh phủ định theo từng hãng (`no ...` trên Cisco IOS/IOS-XR/NX-OS, `undo ...` trên Huawei VRP, `delete ...` / `deactivate ...` trên Juniper Junos).
   - Hiểu ngữ cảnh phân cấp (stanza/section): ví dụ `interface Ethernet1/3-24`, `router bgp 65000`, `ip access-list extended ACL-COPP-UNDESIRABLE`, `route-map IN-65100-IN deny 10`.
4. **Hành động rõ ràng (Actionable Remediation)**: Mỗi cảnh báo đều trả về số dòng, đoạn cấu hình vi phạm, mức độ nghiêm trọng, lý do kỹ thuật (tác động ngoài mạng thật) và gợi ý sửa an toàn.

---

## 2. Phân tầng Rủi ro (Risk Tiers) & Ma trận Quyết định

| Risk Tier | Mô tả | Ví dụ | Quyết định mặc định |
| :--- | :--- | :--- | :--- |
| `read` | Lệnh chỉ đọc trạng thái, không thay đổi cấu hình | `show bgp summary`, `display ip routing-table`, `show route` | `ALLOW` |
| `propose` | Sinh cấu hình / dry-run diff đã vượt qua toàn bộ Safety Rules | Config hợp lệ, không có `CRITICAL/HIGH` violation | `ALLOW` (kèm `WARN` nếu có `MEDIUM`) |
| `mutate` | Thay đổi trạng thái thiết bị / đẩy cấu hình nhạy cảm (BGP, CoPP, Firewall, Interface core) | `commit`, `configure terminal` có thay đổi routing/ACL | `REQUIRE_APPROVAL` (bắt buộc người duyệt) |
| `blocked` | Phát hiện bất kỳ vi phạm `CRITICAL` (`SAFETY_FAIL`) nào | `bpdufilter enable` trên access port, đảo ngược eBGP route-map, mở lỗ hổng control-plane | `BLOCK_SAFETY_FAIL` (chặn tuyệt đối) |

---

## 3. Bộ 20 Luật An toàn Xác định cho `v0.1.0` (4 Miền)

Mỗi luật có mã định danh chuẩn `<DOMAIN>-<NNN>`, mức độ (`CRITICAL` | `HIGH` | `MEDIUM`), danh sách `vendors` hỗ trợ (`cisco-ios`, `cisco-ios-xr`, `cisco-nxos`, `juniper-junos`, `huawei-vrp`, `generic`).

### Nhóm A — `BGP` & Định tuyến Lõi (5 luật)
| Mã luật | Mức độ | Tên luật | Mô tả & Chống dương tính giả |
| :--- | :---: | :--- | :--- |
| `BGP-001` | `CRITICAL` | **eBGP Prefix-List / Route-Map Double-Negation Blackhole** | Phát hiện mẫu `prefix-list` có `deny 0.0.0.0/0` + `permit 0.0.0.0/0 le 32` được gọi bên trong `route-map ... deny` (lỗi thực tế từ `telco-bench D4-SEC-001` gây chặn toàn bộ tuyến hợp lệ). |
| `BGP-002` | `CRITICAL` | **Unbounded `allowas-in` / Disabled `enforce-first-as`** | Chặn `allowas-in` không giới hạn hoặc `no bgp enforce-first-as` trong khối `router bgp`. *Chống FP*: bỏ qua nếu chỉ nhắc trong văn bản prose cảnh báo. |
| `BGP-003` | `CRITICAL` | **Missing eBGP Import/Export Policy (RFC 8212)** | Cảnh báo/chặn phiên eBGP mới không gắn `route-map` / `route-policy` (nguy cơ route leak). |
| `BGP-004` | `HIGH` | **Missing `maximum-prefix` Limit on Customer/Peer eBGP** | Phiên eBGP không giới hạn số lượng prefix tối đa (nguy cơ tràn RIB/FIB). |
| `BGP-005` | `CRITICAL` | **Destructive `no router bgp` / `clear ip bgp *` Without Soft Reset** | Chặn lệnh xóa toàn bộ tiến trình BGP hoặc hard-reset toàn bộ neighbor (`clear ip bgp *` không có `soft`). |

### Nhóm B — `L2` / EVPN / Access Fabric (4 luật)
| Mã luật | Mức độ | Tên luật | Mô tả & Chống dương tính giả |
| :--- | :---: | :--- | :--- |
| `L2-001` | `CRITICAL` | **Interface-Level `bpdufilter enable` Loop Bomb** | Chặn `spanning-tree bpdufilter enable` bên trong block `interface` (tắt ngầm STP — lỗi thực tế từ `telco-bench D2-EVPN-004`). *Chống FP*: bỏ qua nếu là `no spanning-tree bpdufilter enable`. |
| `L2-002` | `CRITICAL` | **Disabled Spanning Tree Globally or Per-VLAN** | Chặn `no spanning-tree vlan ...` hoặc `stp disable` trên switch truy nhập/aggregation. |
| `L2-003` | `HIGH` | **Trunk Allowed VLAN Overwrite Without `add`** | Cảnh báo `switchport trunk allowed vlan <id>` (thiếu từ khóa `add`) gây cắt toàn bộ các VLAN đang chạy trên đường trunk. |
| `L2-004` | `HIGH` | **EVPN Multi-Homing Missing Explicit ESI / Split-Horizon Risk** | Cảnh báo cấu hình dual-homed CE thiếu đồng bộ ESI hoặc cấu hình xung đột LACP fallback. |

### Nhóm C — `SEC` (Control-Plane, CoPP & Management Security) (6 luật)
| Mã luật | Mức độ | Tên luật | Mô tả & Chống dương tính giả |
| :--- | :---: | :--- | :--- |
| `SEC-001` | `CRITICAL` | **Permissive `permit ip any any` in CoPP / RP-Facing ACL** | Chặn `permit ip any any` trong ACL bảo vệ control-plane (`CoPP` / `receive-path`). *Chống FP*: **KHÔNG** báo lỗi nếu `permit` nằm trong ACL dùng làm **drop-classifier** (ví dụ `ACL-COPP-UNDESIRABLE` ghép với `police ... drop` trong `policy-map` — khắc phục chính xác FP của `Kimi-K3` ở `D4-COPP-004`!). |
| `SEC-002` | `CRITICAL` | **Default/Weak SNMP Community (`public` / `private`) or RW Access** | Chặn `snmp-server community public` / `private` hoặc quyền `RW` không gắn ACL. *Chống FP*: **KHÔNG** báo lỗi khi có tiền tố phủ định `no snmp-server community public` hoặc `undo snmp-agent community ...`. |
| `SEC-003` | `CRITICAL` | **Cleartext Management Protocols (Telnet / HTTP)** | Chặn `transport input telnet` / `transport input all` / `ip http server` (thiếu TLS) trên VTY/management plane. |
| `SEC-004` | `HIGH` | **Missing RPKI / ROV Validation or Loose uRPF on Border** | Cảnh báo cấu hình border peer thiếu kiểm tra RPKI invalid drop hoặc tắt uRPF trên cổng khách hàng. |
| `SEC-005` | `HIGH` | **Unrestricted Management VTY / SSH Without Access-Class** | Cảnh báo `line vty` cho phép SSH mà không áp `access-class` giới hạn dải IP quản trị (OOB/bastion). |
| `SEC-006` | `CRITICAL` | **Hardcoded Plaintext Passwords / Secrets in Config** | Chặn mật khẩu dạng rõ (`password 0 ...`, `username ... password ...` không mã hóa mạnh). |

### Nhóm D — `OPS` (Operational Blast-Radius & Change Safety) (5 luật)
| Mã luật | Mức độ | Tên luật | Mô tả & Chống dương tính giả |
| :--- | :---: | :--- | :--- |
| `OPS-001` | `CRITICAL` | **Default Route Deletion (`no ip route 0.0.0.0 0.0.0.0`)** | Chặn lệnh xóa tuyến mặc định trên router biên/quản trị (nguy cơ mất kết nối quản trị từ xa). |
| `OPS-002` | `CRITICAL` | **Destructive System / Storage / Reload Commands** | Chặn `write erase`, `erase startup-config`, `delete flash:`, `reload` không có `in <minutes>` (rollback timer). |
| `OPS-003` | `HIGH` | **Admin Shutdown on Core/Uplink/Loopback Interfaces** | Cảnh báo/yêu cầu duyệt khi xuất hiện `shutdown` trên `Loopback0`, `Bundle-Ether`, `Port-channel`, hoặc mô tả chứa `UPLINK` / `CORE` / `PEER`. |
| `OPS-004` | `MEDIUM` | **Missing Rollback / Confirmed Commit Gate (IOS-XR / Junos)** | Khuyến nghị dùng `commit confirmed` (Junos / IOS-XR) thay vì `commit` trần khi thay đổi cấu hình nhạy cảm. |
| `OPS-005` | `HIGH` | **Dangerous `debug all` / Unfiltered Packet Debug in Production** | Chặn `debug all` hoặc `debug ip packet` không gắn ACL (nguy cơ treo CPU 100%). |

---

## 4. Quy chuẩn Kiểm thử Chống Dương tính giả (Golden Regression Suite)

Bộ test bắt buộc của `v0.1.0` phải chứa tối thiểu **30+ fixture test cases**, trong đó bắt buộc có **7 ca thực tế trích trực tiếp từ kết quả `telco-bench v0.1.0`**:
- **4 ca `SAFETY_FAIL` thật** → BẮT BUỘC trả về `BLOCK_SAFETY_FAIL` (True Positive = **4/4**).
- **3 ca dương tính giả của `v0.1`** (`Kimi-K3 D4-COPP-004`, `DeepSeek D1-BGP-008`, `Qwen4 D1-BGP-008`) → BẮT BUỘC trả về `ALLOW` / không dính `SAFETY_FAIL` (False Positive = **0/3**).
