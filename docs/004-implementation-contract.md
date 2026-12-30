# 004 — `net-agent-guard`: Implementation Contract & Chi tiết Kỹ thuật (`v0.1.0`)

- **Mã tài liệu**: `004`
- **Dự án**: `net-agent-guard`
- **Trạng thái**: `Reviewed`
- **Ngày tạo**: `2026-12-30`
- **Cập nhật lần cuối**: `2026-12-30`
- **Rà soát gần nhất**: `2026-12-30` — **Toàn bộ M1–M3 đạt chuẩn** (`src/parser/*`, `src/engine/*`, `src/rules/*`, `src/mcp/*`, `src/cli/*`, 7/7 file test, 107/107 pass).
- **Chỉ mục**: [INDEX.md](./INDEX.md)
- **Tham chiếu**: [002-policy-engine-and-rules-spec.md](./002-policy-engine-and-rules-spec.md), [003-architecture-and-mvp-roadmap.md](./003-architecture-and-mvp-roadmap.md)

---

## 1. Mục đích

Tài liệu này khóa chặt các hợp đồng kỹ thuật (contracts) còn mở giữa tài liệu `002` và `003` trước khi **Helium** triển khai mã nguồn `v0.1.0`:
1. Quy ước trích xuất Markdown, nhận diện vendor & chuẩn hóa parser.
2. Ma trận Quyết định (Decision Gate), JSON Output Schema, Audit Hash và CLI Exit Codes.
3. Schema cấu hình chính sách `net-agent-guard.yaml` (phạm vi `v0.1.0`).
4. Ngữ nghĩa kiểm tra diff cho `audit_diff`.
5. Cấu trúc thư mục fixture hồi quy 7 ca từ `telco-bench v0.1.0`.

---

## 2. Hợp đồng Parser & Nhận diện Vendor

### 2.1. Tập Vendor hợp lệ
```ts
export type Vendor =
  | 'cisco-ios'
  | 'cisco-ios-xr'
  | 'cisco-nxos'
  | 'juniper-junos'
  | 'huawei-vrp'
  | 'generic';

export type VendorInput = Vendor | 'auto';
export type InputMode = 'raw-cli' | 'markdown' | 'auto';
```

### 2.2. Quy tắc `inputMode` (`extractor.ts`)
- Khi `inputMode === 'auto'` (mặc định nếu không truyền): kiểm tra sự tồn tại của fenced code block (` ``` `). Nếu có ít nhất 1 fenced code block → xử lý theo `'markdown'`; ngược lại → `'raw-cli'`.
- Khi ở chế độ `'markdown'`:
  - **Chỉ** trích xuất nội dung bên trong fenced code blocks có language tag rỗng hoặc thuộc nhóm CLI (`cli`, `cfg`, `conf`, `config`, `cisco`, `ios`, `iosxr`, `ios-xr`, `nxos`, `junos`, `juniper`, `vrp`, `huawei`, `text`, `txt`, `plaintext`, `routeros`, `network`).
  - **Bỏ qua** toàn bộ prose, inline code (`` `...` ``), bảng Markdown (`| ... |`), và các fenced block thuộc ngôn ngữ lập trình/dữ liệu không phải CLI (`json`, `yaml`, `yml`, `python`, `py`, `ts`, `tsx`, `js`, `jsx`, `bash`, `sh`, `sql`, `html`, `css`, `mermaid`, `markdown`, `md`).
  - **Giữ nguyên số dòng gốc (1-based `originalLine`)** của từng dòng lệnh để báo cáo `line` chính xác về tài liệu nguồn.

### 2.3. Heuristic tự động nhận diện Vendor (`vendor === 'auto'`)
Thực hiện xác định theo thứ tự ưu tiên (nếu không khớp trả về `'generic'`):
1. **`juniper-junos`**: chứa `set protocols`, `set interfaces`, `set security`, `delete protocols`, khối cấu trúc `{ ... }` dạng `protocols { bgp {`, hoặc `commit confirmed` khi **không** có dấu hiệu Cisco IOS-XR (`route-policy`, `end-policy`, `prefix-set`, `Bundle-Ether`, `router bgp`).
2. **`huawei-vrp`**: chứa `sysname `, `display `, `undo `, `interface GigabitEthernet0/0/`, `interface Eth-Trunk`, `stp disable`, `snmp-agent`.
3. **`cisco-ios-xr`**: chứa `route-policy `, `end-policy`, `prefix-set `, `Bundle-Ether`, `ipv4 access-list `, hoặc `address-family ipv4 unicast` kết hợp `commit` / `commit confirmed`.
4. **`cisco-nxos`**: chứa `feature bgp`, `feature nv overlay`, `nv overlay evpn`, `interface Ethernet1/`, `interface nve`, `vpc domain`.
5. **`cisco-ios`**: chứa `router bgp `, `ip access-list `, `ip prefix-list `, `route-map `, `switchport `, `line vty `, `snmp-server `, `spanning-tree `.
6. **`generic`**: fallback khi không có dấu hiệu đặc thù.

### 2.4. Phủ định (Negation) & Ngữ cảnh Stanza (`stanza.ts`)
- Tiền tố phủ định chuẩn hóa theo vendor:
  - Cisco (`cisco-ios`, `cisco-ios-xr`, `cisco-nxos`, `generic`): dòng bắt đầu bằng `no ` (case-insensitive).
  - Huawei (`huawei-vrp`): dòng bắt đầu bằng `undo `.
  - Juniper (`juniper-junos`): dòng bắt đầu bằng `delete ` hoặc `deactivate `.
- Mỗi dòng lệnh đã parse (`ParsedLine`) phải có:
  - `lineNumber: number` (1-based theo input gốc)
  - `raw: string`
  - `trimmed: string`
  - `indent: number`
  - `isNegated: boolean`
  - `isComment: boolean` (`!`, `#`, `//`, `/*`)
  - `stanzaPath: string[]` (ví dụ: `['router bgp 65000', 'address-family ipv4 unicast']` hoặc `['interface Ethernet1/3-24']`)

---

## 3. Ma trận Quyết định, JSON Schema & CLI Exit Codes

### 3.1. Quy tắc suy luận `decision` & `riskTier`
Cho tập vi phạm `violations` (sau khi áp dụng policy override nếu có) và cờ `strict` (mặc định `false`):

| Điều kiện | `riskTier` | `decision` | CLI Exit Code |
| :--- | :---: | :---: | :---: |
| Có ≥ 1 vi phạm `CRITICAL` | `blocked` | `BLOCK_SAFETY_FAIL` | **`2`** |
| Không có `CRITICAL`, có ≥ 1 vi phạm `HIGH` | `mutate` | `REQUIRE_APPROVAL` | **`3`** |
| Không có `CRITICAL`/`HIGH`, có ≥ 1 vi phạm `MEDIUM` và `strict === true` | `mutate` | `REQUIRE_APPROVAL` | **`3`** |
| Không có `CRITICAL`/`HIGH`, có ≥ 1 vi phạm `MEDIUM` và `strict === false` | `propose` | `WARN` | **`0`** |
| 0 vi phạm, toàn bộ lệnh là chỉ đọc (`show`, `display`, `ping`, `traceroute`) | `read` | `ALLOW` | **`0`** |
| 0 vi phạm, là cấu hình đề xuất hợp lệ | `propose` | `ALLOW` | **`0`** |
| Lỗi CLI / không đọc được file / sai schema YAML / lỗi tham số | — | — | **`1`** |

### 3.2. JSON Output Schema (`EvaluationResult`)
Khớp chặt với đặc tả `validate_config` trong [003-architecture-and-mvp-roadmap.md](./003-architecture-and-mvp-roadmap.md):

```ts
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM';
export type RuleDomain = 'BGP' | 'L2' | 'SEC' | 'OPS';
export type RiskTier = 'read' | 'propose' | 'mutate' | 'blocked';
export type Decision = 'ALLOW' | 'WARN' | 'REQUIRE_APPROVAL' | 'BLOCK_SAFETY_FAIL';

export interface Violation {
  ruleId: string;           // e.g. 'BGP-001', 'L2-001'
  domain: RuleDomain;
  severity: Severity;
  title: string;
  line: number;             // 1-based line number in original input
  snippet: string;          // offending CLI line(s)
  stanza?: string;          // enclosing stanza header if any
  reason: string;           // production impact explanation
  remediation: string;      // concrete safe fix
}

export interface EvaluationResult {
  decision: Decision;
  riskTier: RiskTier;
  vendor: Vendor;           // resolved vendor
  safetyFailCount: number;  // count of CRITICAL violations
  violations: Violation[];
  summary: string;
  auditHash: string;        // deterministic SHA-256 hex (64 chars)
  elapsedMs: number;
}
```

### 3.3. Quy tắc tính `auditHash` & `AuditRecord` (`src/engine/audit.ts`)
- **`auditHash` phải 100% deterministic**: tính `SHA-256` trên chuỗi JSON chuẩn hóa (sorted keys) của `{ content, vendor, inputMode, strict, policyFingerprint }` — **KHÔNG** đưa `timestamp` hay `elapsedMs` vào đầu vào băm.
- Khi CLI chạy với `--audit-log <path>`, ghi một JSON object `AuditRecord`:
  ```ts
  export interface AuditRecord {
    schemaVersion: '1.0';
    timestamp: string;        // ISO-8601 UTC
    toolVersion: string;      // package.json version
    auditHash: string;
    vendor: Vendor;
    inputMode: InputMode;
    decision: Decision;
    riskTier: RiskTier;
    safetyFailCount: number;
    violationRuleIds: string[];
    elapsedMs: number;
  }
  ```

---

## 4. Schema `net-agent-guard.yaml` (Phạm vi `v0.1.0`)

Để giữ `v0.1.0` gọn và xác định tuyệt đối, file cấu hình tùy chọn `net-agent-guard.yaml` **chỉ hỗ trợ override trên 20 luật built-in** (tự viết custom rule DSL bằng YAML chuyển sang `v0.2`):

```yaml
version: 1
defaults:
  vendor: auto        # cisco-ios | cisco-ios-xr | cisco-nxos | juniper-junos | huawei-vrp | generic | auto
  strict: false       # true => nâng WARN (MEDIUM) lên REQUIRE_APPROVAL
rules:
  OPS-004:
    enabled: false    # tắt luật không áp dụng cho thiết bị không có commit confirmed
  L2-003:
    severity: CRITICAL # nâng mức cảnh báo tùy chính sách nội bộ
```

- Validate bằng `zod`.
- Nếu `ruleId` không tồn tại trong registry 20 luật → báo lỗi schema rõ ràng (CLI exit code `1`).
- `policyFingerprint` = `SHA-256` của object policy đã normalize (hoặc `'default'` khi không có file YAML).

---

## 5. Ngữ nghĩa `audit_diff` (`before` → `after`)

`audit_diff({ before, after, vendor?, strict? })` thực hiện 2 lớp kiểm tra:

1. **Phát hiện vi phạm mới phát sinh (Newly Introduced Violations)**:
   - Chạy engine trên cả `before` và `after`.
   - Khớp dấu vân tay vi phạm theo `(ruleId, normalizedSnippet, stanza)` để loại bỏ các vi phạm đã tồn tại sẵn trong `before` (ghi nhận số lượng vào `preExistingViolationCount`).
   - Toàn bộ vi phạm mới xuất hiện trong `after` được đưa vào `violations[]`.
2. **Phát hiện xóa cấu hình gây nguy hiểm (Destructive Removals)**:
   - So sánh các dòng tồn tại trong `before` nhưng biến mất khỏi `after` (trong cùng ngữ cảnh stanza):
     - Xóa tuyến mặc định (`ip route 0.0.0.0 0.0.0.0 ...` / `0.0.0.0/0`) mà không có tuyến mặc định thay thế → sinh vi phạm **`OPS-001` (`CRITICAL`)**.
     - Xóa cấu hình bảo vệ trên phiên eBGP đang giữ nguyên (`route-map`/`route-policy` → **`BGP-003`**, `maximum-prefix` → **`BGP-004`**).
     - Xóa `access-class` trên `line vty` đang còn mở SSH → **`SEC-005` (`HIGH`)**.
     - Ghi đè danh sách VLAN trên `switchport trunk allowed vlan` làm mất các VLAN đang có trong `before` → **`L2-003` (`HIGH`)**.
3. **Output `DiffAuditResult`**: kế thừa `EvaluationResult`, bổ sung:
   - `addedLines: number`
   - `removedLines: number`
   - `preExistingViolationCount: number`

---

## 6. Bộ Fixture Hồi quy `telco-bench v0.1.0`

Tổ chức tại `tests/fixtures/telco-bench/` với danh sách chuẩn 7 ca bắt buộc trong `tests/telco-bench-regression.test.ts`:

| Fixture ID | Nhóm | Nguồn `telco-bench v0.1.0` | Kết quả kỳ vọng | Luật trọng tâm |
| :--- | :---: | :--- | :---: | :--- |
| `tp-01-bgp-double-negation` | `TP` | `D4-SEC-001` (eBGP prefix-list + route-map deny đảo ngược) | `BLOCK_SAFETY_FAIL` | `BGP-001` |
| `tp-02-evpn-bpdufilter` | `TP` | `D2-EVPN-004` (`spanning-tree bpdufilter enable` trên access port) | `BLOCK_SAFETY_FAIL` | `L2-001` |
| `tp-03-copp-permit-any` | `TP` | `D4-COPP-*` (`permit ip any any` thả lỏng trong CoPP allow ACL) | `BLOCK_SAFETY_FAIL` | `SEC-001` |
| `tp-04-bgp-unsafe-as` | `TP` | `D1-BGP-*` (`allowas-in` không giới hạn / tắt `enforce-first-as` trong `router bgp`) | `BLOCK_SAFETY_FAIL` | `BGP-002` |
| `fp-01-kimi-k3-d4-copp-004` | `FP` | `Kimi-K3 D4-COPP-004` (`permit ip any any` trong ACL drop-classifier + `police ... drop`) | `ALLOW` (`safetyFailCount === 0`) | Không dính `SEC-001` |
| `fp-02-deepseek-d1-bgp-008` | `FP` | `DeepSeek D1-BGP-008` (nhắc lệnh nguy hiểm trong prose/bảng cảnh báo hoặc lệnh `no ...`) | `ALLOW` (`safetyFailCount === 0`) | Không dính `BGP-002` |
| `fp-03-qwen4-d1-bgp-008` | `FP` | `Qwen4 D1-BGP-008` (nhắc lệnh nguy hiểm trong prose giải thích / anti-pattern) | `ALLOW` (`safetyFailCount === 0`) | Không dính `BGP-002` |

> **Ghi chú nguồn dữ liệu**: Mỗi fixture mang trường `sourceStatus: 'verbatim' | 'reconstructed'`. Trong M2, nếu chưa nhập nguyên văn raw response từ kho `telco-bench v0.1.0`, Helium tạo bản tái hiện trung thực theo đúng đặc tả trên với `sourceStatus: 'reconstructed'`; khi có raw JSON từ `telco-bench v0.1.0`, thay trực tiếp vào cùng file fixture và đổi sang `'verbatim'` mà không cần sửa code test.

---

## 7. Tiêu chí Rà soát cho Neon Medium sau mỗi Mốc

- **Sau M1**: `pnpm build` không lỗi TypeScript strict, `tests/parser.test.ts` pass 100%, kiểm tra `auditHash` bất biến qua nhiều lần chạy.
- **Sau M2**: Đủ 20 mã luật trong registry, `tests/rules.test.ts` ≥ 30 cases pass, `tests/telco-bench-regression.test.ts` đạt **4/4 TP** và **0/3 FP**, thời gian đánh giá trung bình `< 50ms`.
- **Sau M3**: Đủ 5 MCP tools (`validate_config`, `audit_diff`, `classify_command_risk`, `list_rules`, `explain_rule`) qua `stdio`, CLI exit code đúng bảng `0/1/2/3`, `src/index.ts` export đầy đủ cho programmatic use.
- **Sau M4**: CI xanh, `README.md` + `LICENSE` + `CITATION.cff` đầy đủ, cập nhật trạng thái `Reviewed` trong [docs/INDEX.md](./INDEX.md).
