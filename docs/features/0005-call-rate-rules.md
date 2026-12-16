# 0005. F3 — Rule call rate tổng quát

- **Trạng thái:** Hoàn tất
- **Commit:** <hash, điền khi commit>
- **Ngày:** 2026-12-15

## Mục tiêu

Hoàn tất mục F3 trong [FEATURE.md](../../FEATURE.md): *rule call rate cấu hình được, theo mô hình
tổng quát (dimension, window, threshold, điểm), dùng bộ đếm Redis hoặc in-memory*.

Trước F3, backend Asterisk có đúng 3 giới hạn cố định trong code:
- Số cuộc gọi theo số gọi.
- Số cuộc gọi theo IP nguồn.
- Số caller khác nhau theo thiết bị (check `device_instance` riêng).

Ngưỡng nằm trong file cấu hình, muốn đổi phải restart. Không có Redis thì cả hai check chỉ báo
`unavailable`.

## Phạm vi

Có:
- **Rule tổng quát** `{code, name, dimension, distinct, window_seconds, threshold, points, mode}`.
  Ví dụ "hơn 20 số bị gọi khác nhau bởi một caller trong 5 phút" (dò số kiểu wangiri) hoặc "hơn 50
  cuộc gọi tới một số trong 1 phút".
- **Tối đa 32 rule**, chạy chung trong check `call_rate`, mỗi rule có chế độ off/monitor/enforce
  riêng (F2).
- **Sửa trên dashboard:** panel "Call rate rules" trên trang "Features & rules" cho phép thêm, sửa,
  xoá, đổi chế độ, và quay về rule của file cấu hình. Cần quyền operator, có ghi nhật ký. Có hiệu
  lực từ cuộc gọi kế tiếp.
- **Lưu bền vững:** PostgreSQL (migration `008_rate_rules.sql`) hoặc `rate-rules.json`.
- **Bộ đếm Redis hoặc in-memory:** chọn qua `rate_limit.counter`. Mặc định: có `redis_address` thì
  dùng Redis, không thì dùng bộ nhớ.
- **Tương thích ngược:** cấu hình cũ sinh ra đúng 3 rule mặc định với mã, điểm và ngưỡng như trước.

Cố ý không có:
- **Rule theo trunk.** Backend Asterisk không có khái niệm trunk.
- **Chia sẻ bộ đếm in-memory giữa nhiều backend.** Muốn vậy thì dùng Redis.

## Thiết kế

**Rule** ([ratelimit/rules.go](../../internal/telemetrybackend/ratelimit/rules.go)):

| Trường | Ý nghĩa |
| --- | --- |
| `dimension` | Gom cuộc gọi theo: `caller`, `called`, `source_ip`, `sip_instance`, `user_agent` |
| `distinct` | Rỗng: đếm **cuộc gọi**, cùng Call-ID chỉ tính 1 lần. Có giá trị (`caller`, `called`, `source_ip`): đếm **số giá trị khác nhau** của trường đó. |
| `window_seconds` | Cửa sổ trượt, 1 – 86.400 |
| `threshold` | Báo khi số đếm, **tính cả cuộc gọi này**, lớn hơn giá trị này |
| `points` | 0 – 100, cộng vào điểm của cuộc gọi |
| `code` | Mã finding, chữ in hoa. Không được trùng giữa các rule hay với mã của check khác (vd `NUMBER_BLACKLIST_MATCH`). |
| `mode` | `enforce` (mặc định) / `monitor` / `off` |

- Số điện thoại được đổi sang dạng quốc tế (`default_country_code`) trước khi đếm, nên `0909…` và
  `+84909…` là một số.
- Finding mang `code` và `points` của rule. `detail` có dạng
  `Calls from one number: 11 in 60s, limit 10`.
- Cuộc gọi thiếu trường mà rule cần (vd không có `+sip.instance`) thì rule đó bỏ qua. Nếu không rule
  nào đếm được, check báo `not_applicable`.

**Rule mặc định:** khi không khai báo `rate_rules`, backend sinh ra 3 rule từ `rate_limit` và
`instance_fraud`:

| Code | Đếm | Mặc định | Điểm |
| --- | --- | --- | --- |
| `CALLER_RATE_HIGH` | cuộc gọi theo số gọi | > 10 trong 60 s | 20 |
| `SOURCE_IP_RATE_HIGH` | cuộc gọi theo IP nguồn | > 30 trong 60 s | 20 |
| `INSTANCE_MULTIPLE_CALLERS` | số gọi khác nhau theo thiết bị | > 3 trong 60 s | 25 |

- Check `device_instance` vì vậy không còn tồn tại riêng; nó là rule thứ 3 của `call_rate`.
- Đặt `checks.modes.device_instance` sẽ bị từ chối, kèm thông báo chỉ sang rule mới.

**Bộ đếm** ([ratelimit/counter.go](../../internal/telemetrybackend/ratelimit/counter.go)):
- **Redis:**
  - Một script Lua xử lý mọi rule trong **một lần gọi**, mỗi key có cửa sổ riêng. Trước F3 cần 2 lần
    gọi.
  - Key được băm từ `dimension | distinct | window | giá trị`. Hai rule đếm cùng một thứ dùng chung
    một bộ đếm, và đổi ngưỡng hay điểm không làm mất số đếm.
- **Memory:**
  - Cùng ngữ nghĩa với Redis, có test so sánh trực tiếp hai bên.
  - Mỗi cửa sổ giữ thứ tự thêm vào, nên bỏ phần tử hết hạn có chi phí O(1) trung bình.
  - Cửa sổ không còn ai dùng được dọn mỗi 30 giây.
  - Giới hạn `max_memory_keys` (mặc định 200.000). Khi đầy, check báo `unavailable` thay vì xoá số
    đếm còn hiệu lực.

**Lưu trữ** ([ratelimit/ruleset.go](../../internal/telemetrybackend/ratelimit/ruleset.go)):
- Danh sách rule được lưu **nguyên khối**. Chưa lưu gì nghĩa là dùng rule của file cấu hình.
  Đã lưu (kể cả danh sách rỗng) thì danh sách đó thay hẳn rule của file cấu hình. "Reset" xoá bản đã
  lưu.
- Như mọi thay đổi khác, backend lưu trước rồi mới áp dụng: lưu lỗi thì không đổi gì và trả 503.
- Bản đã lưu mà không còn hợp lệ (ví dụ mã trùng với một check mới) sẽ làm backend **dừng lúc khởi
  động** và báo lỗi, thay vì âm thầm bỏ rule.

**API backend:**
- `GET /v1/rate-rules` trả `rules`, `saved`, `defaults`, `counter`, `dimensions`, `distinct_fields`.
- `PUT /v1/rate-rules` với `{"rules": [...]}` thay cả danh sách. Trả 400 kèm lý do nếu không hợp lệ.
- `DELETE /v1/rate-rules` quay về rule của file cấu hình.
- dashboard-api chuyển tiếp cả 3 route: xem cần quyền viewer, đổi cần operator và được ghi nhật ký.

## Code và dữ liệu

- **`internal/telemetrybackend/ratelimit/`:**
  - `rules.go`, `evaluate.go`, `counter.go`, `ruleset.go`, `ratelimit.lua` (đếm theo từng key)
  - Bỏ `ratelimit.go` (`Limiter`) và `instanceguard.go` (`InstanceGuard`).
- **`internal/telemetrybackend/`:**
  - `checks.go`: `checkCallRate`; bỏ `CheckDeviceInstance`.
  - `rateapi.go`: 3 route ở trên.
  - `handler.go`: `Engine` có `Counter`, `RateRules`, `CountryCode` thay cho `Limiter`/`Instances`.
    `/healthz` có thêm `rate_counter`.
  - `config.go`: `rate_rules`, `rate_limit.counter`, `rate_limit.max_memory_keys`,
    `rate_limit.rules_file`.
  - `event.go`: `ReservedCode`; 3 mã rate rời khỏi bảng điểm cố định.
- **`internal/telemetrybackend/jsonfile/`:** thêm `Read`.
- **PostgreSQL:**
  - `migrations/008_rate_rules.sql`: bảng `screening_rate_rules`, một dòng `jsonb` cho mỗi tenant.
  - `internal/postgres/screening.go`: `LoadRules`, `SaveRules`, `ResetRules`.
- **`cmd/call-telemetry-backend/main.go`:** chọn bộ đếm và tạo `RuleSet`.
- **Dashboard:**
  - Go: `internal/dashboard/blacklist.go` (3 route chuyển tiếp), `internal/dashboard/config.go`.
  - Frontend:
    - `dashboard/src/rates.tsx`: panel và hộp thoại rule.
    - `api.ts`
    - `features.tsx`: thẻ "Call rate" hiện số rule và bộ đếm; bỏ thẻ "Device instance".
    - `modes.tsx`: bỏ dòng `device_instance`.
  - E2E: thêm test trong `dashboard/e2e/telemetry.spec.ts`.
- **Demo và triển khai** (`examples/asterisk-demo/`):
  - `package.sh` và `setup-database.sh`: thêm migration 008.
  - `TELEMETRY_SCHEMA.md`, `TESTING.md`, `setup_backend.md`, `DEPLOY.md`.

## Vận hành

- **Không bắt buộc sửa cấu hình:** `rate_limit` và `instance_fraud` cũ vẫn chạy như trước.
- **Có PostgreSQL:** chạy lại `setup-database.sh` để áp migration 008. Nếu thiếu bảng, backend dừng
  lúc khởi động.
- **Bộ đếm Redis bắt đầu lại từ 0 khi cập nhật**, vì key đổi tên.
- **Khai báo rule trong file cấu hình,** thay cho `rate_limit`/`instance_fraud`. Không được dùng cả
  hai cùng lúc:

```json
"rate_rules": [
  { "code": "CALLER_RATE_HIGH", "name": "Calls from one number", "dimension": "caller",
    "window_seconds": 60, "threshold": 10, "points": 20 },
  { "code": "WANGIRI_SCAN", "name": "Numbers dialled by one caller", "dimension": "caller",
    "distinct": "called", "window_seconds": 300, "threshold": 20, "points": 35, "mode": "monitor" }
]
```

- **Bộ đếm in-memory** đặt lại khi restart và không chia sẻ giữa nhiều backend. Dùng Redis cho môi
  trường thật.

## Kiểm chứng

**Test tự động** (mô tả từng test trong [docs/testing.md](../testing.md)):
- **Unit:** 27 package pass, coverage 50,4% (F2: 48,3%).
- **Integration** (`-race`): 239 test và subtest pass, 0 skip.
  - `TestRedisCounterMatchesMemoryCounter` chạy cùng một chuỗi cuộc gọi qua Redis thật và bộ đếm
    memory, và đòi hai bên cho cùng kết quả (2 key với 2 cửa sổ khác nhau).
  - `TestScreeningStorage` chạy migration 008 với đúng quyền mà migration cấp.
- **E2E:** 7/7 pass. Test mới thêm rule trên UI, gọi 2 cuộc tới cùng một số và thấy cuộc thứ 2 bị
  cộng 30 điểm, đổi rule sang monitor, rồi quay về rule của file cấu hình.
- **Lưu ý:** một lần chạy unit trùng lúc k6 đang build container thì có 1 test fail, nhưng chạy lại
  4 lần (kể cả chạy song song mạnh) thì không tái hiện được. Nhiều khả năng đó là một test đo thời
  gian của F1 khi máy quá tải. Cần theo dõi thêm nếu lặp lại.

**Trên VM thật** (Asterisk 20 + Redis + PostgreSQL, 192.168.56.10), sau khi áp migration 008 và
cài binary mới, gọi bằng SIPp:
- `caller-rate-burst.csv`: 11 cuộc từ 9010, cuộc thứ 11 có `CALLER_RATE_HIGH` (20 điểm), 10 cuộc
  đầu `clear`.
- `instance-fraud.csv`: 4 số khác nhau trên cùng `+sip.instance`, cuộc thứ 4 có
  `INSTANCE_MULTIPLE_CALLERS` (25 điểm). Đây là check `device_instance` cũ, giờ là một rule.
- Rule tự tạo qua `PUT /v1/rate-rules` (quá 2 cuộc tới cùng một số trong 60 s, 35 điểm): được lưu
  thành 1 dòng trong `screening_rate_rules`, cuộc thứ 3 có `CALLED_BURST_TEST` và chuyển `verify`.
- `DELETE /v1/rate-rules` xoá dòng đã lưu, backend quay về 3 rule mặc định.
- Các dòng thử đã được xoá khỏi lịch sử cuộc gọi.

**Hiệu năng:** k6 ở 100 cuộc gọi/giây cho p95 `start` = 0,99 ms, p99 = 1,23 ms, 0% lỗi
([chi tiết](../perf/2026-12-15-f3-call-rate-rules.md)). Nhanh hơn F2 vì mọi rule được đếm trong một
lần gọi Redis.

## Giới hạn và việc còn lại

- Không có ETag hay version: hai operator sửa cùng lúc thì người lưu sau thắng. Cả hai thay đổi vẫn
  có trong nhật ký.
- Chưa có rule theo dải IP (/24) hay theo tiền tố số. Có thể thêm dimension sau.

## Lịch sử

- 2026-12-15: tạo.
