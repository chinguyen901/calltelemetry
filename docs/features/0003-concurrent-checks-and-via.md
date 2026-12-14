# 0003. F1 — Engine đánh giá: check song song có timeout, và check Via

- **Trạng thái:** Hoàn tất
- **Commit:** <hash, điền khi commit>
- **Ngày:** 2026-12-14

## Mục tiêu

Hoàn tất mục F1 trong [FEATURE.md](../../FEATURE.md). Trước F1, backend Asterisk chạy các check
**tuần tự** và không có timeout riêng: nếu Redis chậm thì Asterisk phải chờ theo. Ngoài ra header Via
mới chỉ được lưu lại, chưa thành check.

## Phạm vi

Có:
- **Chạy song song.** 8 check đầu cuộc gọi chạy cùng lúc. Mỗi check có timeout riêng, và cả lượt
  có ngân sách tổng.
- **Không chặn quyết định.** Check hết giờ ghi trạng thái `timeout`, check bị panic ghi `failed`;
  cả hai đều không chặn quyết định.
- **Thời gian đánh giá.** `evaluation_ms` ghi lại thời gian của cả lượt check.
- **Check Via** với 4 finding mới.
- **Cấu hình mới** (`checks`, `via`), có hiển thị trên trang "Features & rules".

Cố ý không có:
- Bật/tắt từng check, chế độ Monitor (thuộc F2).
- Check `duration` vẫn chạy ở sự kiện kết thúc cuộc gọi, vì chỉ lúc đó mới biết thời lượng.

## Thiết kế

**Runner** ([internal/telemetrybackend/runner/](../../internal/telemetrybackend/runner/runner.go)):
- Mỗi check chạy trong một goroutine, với context có timeout riêng
  (`checks.timeouts_ms.<check>`, nếu không có thì dùng `checks.timeout_ms`).
- Runner trả kết quả khi mọi check đã xong, hoặc khi hết `checks.budget_ms`, tùy cái nào đến trước.
- Check vượt timeout bị ghi `timeout`, kể cả khi nó kịp trả về một kết quả riêng sau khi bị huỷ.
- Check không tôn trọng context sẽ bị bỏ lại khi hết ngân sách. Kết quả muộn của nó bị bỏ đi,
  vì channel có buffer nên goroutine không bị treo.
- Panic được bắt lại và ghi thành `failed`.
- Thứ tự kết quả luôn theo `CheckNames`.
- Mô hình giống `internal/evaluation.Runner` của pipeline SBC, nhưng gọn hơn vì backend xử lý từng
  cuộc gọi một.

**Check không xong:**
- Thêm finding `CHECK_INCOMPLETE` với 0 điểm, `detail` có dạng `call_rate timeout`.
- Finding này cho dashboard thấy chỗ thiếu dữ liệu, nhưng không làm đổi quyết định.
- Quyết định dựa trên các check đã chạy xong.

**Redis:**
- Trước đây client của backend không bật `ContextTimeoutEnabled`, nên go-redis bỏ qua deadline của
  context và chỉ dừng theo `ReadTimeout`. Timeout theo từng check vì vậy không có tác dụng.
- Test với một Redis giả bị treo đã bắt được lỗi này: quyết định mất 300 ms thay vì 40 ms.
- Giờ client được tạo ở [ratelimit.NewClient](../../internal/telemetrybackend/ratelimit/client.go),
  và test dùng chính cấu hình đó.

**Check Via** ([internal/telemetrybackend/via/](../../internal/telemetrybackend/via/via.go)):
- Header Via do proxy phía trước tự ghi, nên đây là bằng chứng yếu (10–20 điểm).
- 4 finding:

| Finding | Điểm | Khi nào |
| --- | --- | --- |
| `VIA_MALFORMED` | 10 | Hop không đúng `SIP/2.0/<transport> <host>[:port]` hoặc thiếu `branch`. Stack SIP thật luôn có cả hai, còn công cụ dò quét tự viết thường thiếu. |
| `VIA_TOO_MANY_HOPS` | 10 | Nhiều hơn `via.max_hops` hop (mặc định 5). |
| `VIA_SOURCE_MISMATCH` | 10 | Sent-by của hop mới nhất là một IP public khác IP gửi thật. IP private/loopback và hostname được bỏ qua, vì NAT. |
| `VIA_HOP_BLACKLIST_MATCH` | 20 | IP của một hop cũ hơn nằm trong blacklist. IP gửi thật đã có check riêng. Chỉ tính một lần. |

- Một dòng Via có thể chứa nhiều hop cách nhau bằng dấu phẩy; parser tách chúng ra.
- **PJSIP gắn `received=<IP thật>;rport` vào hop mới nhất của mọi request**, kể cả khi sent-by đã
  đúng. Vì vậy hop mới nhất chỉ so **sent-by**. Các hop cũ hơn ưu tiên `received=`, vì giá trị này do
  proxy phía trước ghi.
- Điều này chỉ phát hiện được khi chạy qua Asterisk thật (xem phần Kiểm chứng): bản đầu tiên ưu tiên
  `received=` nên trên Asterisk không bao giờ báo sai lệch.

## Code và dữ liệu

- **Package mới:**
  - `internal/telemetrybackend/runner/` (`runner.go`, `runner_test.go`)
  - `internal/telemetrybackend/via/` (`via.go`, `via_test.go`)
- **File mới trong `internal/telemetrybackend/`:**
  - `checks.go`: 8 check dưới dạng closure, `Timeouts`, `DefaultMaxViaHops`.
  - `checks_test.go`
- **`internal/telemetrybackend/handler.go`:** `HandleStart` gọi `runStartChecks`. `Engine` có thêm
  các field `Via` và `Timeouts`, mặc định lấy từ `NewEngine`.
- **`internal/telemetrybackend/event.go`:** điểm cho 4 finding Via; field `evaluation_ms` trong
  `Verdict` và trong `analysis`.
- **`internal/telemetrybackend/config.go`:**
  - section `checks` (`budget_ms`, `timeout_ms`, `timeouts_ms`) và `via` (`max_hops`), có kiểm tra
    hợp lệ (ngân sách 10–1500 ms vì AGI chỉ chờ 2 giây; tên check phải đúng; `max_hops` 1–20).
  - `ConfigSummary` có thêm 2 mục này.
- **Redis client:** `internal/telemetrybackend/ratelimit/client.go` thay cho `openRedis` cũ trong
  `cmd/call-telemetry-backend`.
- **Dashboard:**
  - Go: `internal/dashboard/config.go`.
  - Frontend: `dashboard/src/api.ts`, `dashboard/src/features.tsx` (thẻ "Via headers" và dòng ngân
    sách thời gian).
- **Demo** (`examples/asterisk-demo/`):
  - kịch bản `invite-via-spoofed.xml` + `scenarios/via-spoofed.csv` (bước 8b trong
    `run-all-checks.sh`)
  - `backend.config.json`
  - `TELEMETRY_SCHEMA.md`, `TESTING.md`, `setup_backend.md`
- **k6:** `perf/k6/call-path.js` gửi Via mẫu có `branch`, để không kích hoạt `VIA_MALFORMED`.

Không có migration.

## Vận hành

Không phải sửa gì: cấu hình cũ chạy với giá trị mặc định (300 ms / 150 ms / 5 hop). Muốn chỉnh thì
thêm vào `backend.config.json`:

```json
"via": { "max_hops": 5 },
"checks": { "budget_ms": 300, "timeout_ms": 150, "timeouts_ms": { "call_rate": 250 } }
```

## Kiểm chứng

**Test tự động** (mô tả từng test trong [docs/testing.md](../testing.md)):
- **Unit:** pass, coverage 47,0%. Package `runner` đạt 100%, `via` 95,5%.
- **Integration** (`-race`): 220 test và subtest pass, 0 skip.
- **E2E:** 4/4 pass.
- **Test đáng chú ý:** `TestStartChecksTimeOutWithoutDelayingDecision` dựng một Redis giả nhận kết
  nối nhưng không trả lời, rồi chứng minh 2 check Redis bị cắt ở 40 ms, các check khác vẫn chạy và
  quyết định ra trong khoảng 50 ms.

**Hiệu năng:**
- k6 ở 100 cuộc gọi/giây: p95 `start` = 1,14 ms, 0% lỗi
  ([chi tiết](../perf/2026-12-14-f1-concurrent-checks.md)).
- Tức là không chậm đi so với baseline 1,13 ms của F0.

**Chạy thật trên VM** `vm-asterisk` (Asterisk 20.6 + SIPp):
- Đã cài binary mới lên VM, bản cũ giữ lại dạng `.bak-20261214081040`.

| Kịch bản | Kết quả |
| --- | --- |
| Cuộc gọi sạch (`clean.csv`) | `allow`, đủ 8 check, `via: clear`, `evaluation_ms` 0 |
| 8 (2 hop, hop cũ 203.0.113.50) | `VIA_HOP_BLACKLIST_MATCH` (VM có sẵn dải test 203.0.113.0/24 trong blacklist) → 20 điểm, `allow` |
| 8b (Via giả 198.51.100.77, 6 hop) | `VIA_TOO_MANY_HOPS` + `VIA_SOURCE_MISMATCH` + `VIA_HOP_BLACKLIST_MATCH` → 40 điểm, `verify` |

- Lần chạy 8b đầu tiên **không** có `VIA_SOURCE_MISMATCH`, do PJSIP gắn `received=`. Lỗi đã được sửa
  và có thêm test cho đúng dạng header mà Asterisk chuyển sang.
- Các cuộc gọi thử đã được xóa khỏi lịch sử trên VM.

## Giới hạn và việc còn lại

- Chưa đo trên VM trường hợp Redis bị treo thật. Mới có test giả lập một server nhận kết nối nhưng
  không trả lời.
- E2E dashboard mới chạy ở chế độ demo. Thẻ "Via headers" trên trang Features (chế độ telemetry)
  mới kiểm bằng `tsc`, chưa có test Playwright.
- `VIA_SOURCE_MISMATCH` chỉ có ý nghĩa khi SIP tới thẳng Asterisk. Nếu phía trước Asterisk có SBC,
  hop mới nhất là SBC.

## Lịch sử

- 2026-12-14: tạo.
