# 0004. F2 — Chế độ Off / Monitor / Enforce cho từng check

- **Trạng thái:** Hoàn tất
- **Commit:** <hash, điền khi commit>
- **Ngày:** 2026-12-14

## Mục tiêu

Hoàn tất mục F2 trong [FEATURE.md](../../FEATURE.md). Trước F2, backend Asterisk luôn chạy và tính
điểm đủ 9 check. Muốn thử một check mới, hoặc tạm tắt một check đang báo nhầm, thì phải sửa code.
Pipeline SBC đã có cờ bật/bắt buộc theo trunk, nhưng backend Asterisk thì chưa có gì tương đương.

## Phạm vi

Có:
- **3 chế độ cho mỗi check**, áp dụng cho 8 check đầu cuộc gọi và check `duration` lúc kết thúc:

| Chế độ | Check có chạy? | Finding | Tính điểm? |
| --- | --- | --- | --- |
| `enforce` (mặc định) | Có | Ghi như trước | Có |
| `monitor` | Có | Ghi, gắn `"mode": "monitor"` | Không. Verdict có thêm `monitor_score` và `monitor_decision`: kết quả nếu mọi check đang monitor được enforce. |
| `off` | Không: không tra cứu, không đếm Redis | Không có | Không. `checks` ghi `"off"`. |

- **Đặt mặc định trong cấu hình** (`checks.modes`).
- **Đổi lúc đang chạy từ dashboard:**
  - Panel "Check modes" trên trang "Features & rules", cần quyền operator.
  - Mỗi lần đổi được tự ghi vào nhật ký thay đổi.
  - Áp dụng từ cuộc gọi tiếp theo, không cần restart.
- **Lưu bền vững:** lựa chọn được lưu vào PostgreSQL nếu có, nếu không thì vào file JSON. Sau khi
  restart vẫn giữ nguyên.
- **Hiển thị:**
  - Mỗi thẻ check trên trang Features hiện chế độ thật (Enforce / Monitor / Off, hoặc Mixed nếu thẻ
    gồm 2 check khác chế độ).
  - Cửa sổ chi tiết cuộc gọi trên trang Telemetry hiện quyết định "With monitored checks enforced".

Cố ý không có:
- **Chế độ theo trunk.** Backend Asterisk không có khái niệm trunk như pipeline SBC: chế độ áp dụng
  cho cả backend (theo `tenant`).
- **Đổi điểm của từng finding.** Bảng điểm vẫn cố định trong code; đó là việc của F9.

## Thiết kế

**Package mới [modes/](../../internal/telemetrybackend/modes/modes.go):**
- `Mode` gồm `off` / `monitor` / `enforce`.
- `Registry` giữ chế độ đang dùng:
  - Nạp mặc định từ cấu hình, rồi đè bằng lựa chọn đã lưu.
  - Lựa chọn đã lưu cho một check không còn tồn tại, hoặc có giá trị lạ, sẽ bị bỏ qua.
  - `Registry` nil coi mọi check là `enforce`.
- `Set` **lưu trước rồi mới áp dụng**. Lưu lỗi thì không đổi gì và API trả 503, giống cách
  blacklist xử lý.
- `Store` có 2 bản:
  - `FileStore`: file JSON, ghi nguyên tử.
  - `postgres.Screening`: bảng mới `screening_check_modes`.

**Engine:**
- Đầu mỗi cuộc gọi, engine đọc chế độ của từng check **một lần**. Người dùng đổi chế độ giữa chừng
  thì cuộc gọi đó vẫn dùng một bộ chế độ thống nhất.
- Check `off` không được đưa vào runner. Nhờ vậy check Redis tắt thì không tốn kết nối và không đếm.
- Finding của check `monitor`, kể cả `CHECK_INCOMPLETE`, được gắn `mode: "monitor"`.
- `score()` bỏ qua finding có `mode: "monitor"`.
- `scoreVerdict` tính thêm điểm và quyết định "nếu enforce hết". Hai giá trị này chỉ có khi một check
  monitor thật sự tìm thấy gì đó.
- Finding của check `enforce` giữ nguyên dạng JSON cũ (không có trường `mode`). Đối tác đang đọc
  verdict, ví dụ qua `additional_report_urls`, không bị ảnh hưởng.
- Check `duration` giờ có trạng thái trong `checks`: `match`, `clear` hoặc `off`.

**API backend:**
- `GET /v1/check-modes` trả `{"checks": [{"check", "mode", "default"}]}`.
- `PUT /v1/check-modes/{check}` với body `{"mode": "..."}`. Mã trả về:
  - 400 nếu chế độ lạ.
  - 404 nếu check lạ.
  - 415 nếu không phải JSON.
  - 503 nếu không lưu được.
- dashboard-api chỉ chuyển tiếp 2 route này, giống allowlist và feed:
  - `GET` cần quyền viewer.
  - `PUT` cần quyền operator và được ghi nhật ký kèm body, ví dụ `PUT check-modes/via {"mode":"monitor"}`.

**Ghi file JSON:**
- Có 2 nơi cùng cách "ghi file tạm rồi rename": blacklist và check modes. Cả hai giờ dùng chung
  package [jsonfile/](../../internal/telemetrybackend/jsonfile/jsonfile.go).
- Package này thử rename lại tối đa 5 lần nếu bị lỗi. Lý do: trên Windows, rename đè một file vừa ghi
  đôi khi bị từ chối trong chốc lát, vì một tiến trình khác (trình diệt virus, indexer) đang mở nó.
- Lỗi này đã có sẵn trước F2: `TestListAPI` fail khoảng 3/15 lần trên Windows. Sau khi sửa,
  15/15 lần đều pass.
- Trên Linux, lần rename đầu luôn thành công.

## Code và dữ liệu

- **Package mới:**
  - `internal/telemetrybackend/modes/` (`modes.go`, `modes_test.go`)
  - `internal/telemetrybackend/jsonfile/` (`jsonfile.go`, `jsonfile_test.go`)
- **File mới trong `internal/telemetrybackend/`:**
  - `modeapi.go`: 2 route ở trên.
  - `modes_test.go`
- **`internal/telemetrybackend/checks.go`:** `CheckDuration`, `ModeCheckNames` (8 check đầu cuộc gọi
  + `duration`). `runStartChecks` bỏ qua check `off` và gắn mode cho finding của check `monitor`.
- **`internal/telemetrybackend/event.go`:**
  - `Finding.Mode`.
  - `Verdict.MonitorScore` / `MonitorDecision`, cũng có trong `analysis`.
  - `scoreVerdict`.
- **`internal/telemetrybackend/handler.go`:** field `Engine.Modes`. `NewEngine` tạo registry trong bộ
  nhớ, mọi check là `enforce`. `HandleEnd` tôn trọng chế độ của `duration`.
- **`internal/telemetrybackend/config.go`:** `checks.modes` (kiểm tra tên check và giá trị),
  `checks.modes_file` (mặc định `check-modes.json` cạnh file cấu hình).
- **`internal/telemetrybackend/lists/filestore.go`:** dùng `jsonfile.Write`.
- **PostgreSQL:**
  - `migrations/007_check_modes.sql`: bảng `calltelemetry.screening_check_modes`. Cột `mode` có
    ràng buộc `check` chỉ nhận 3 giá trị. Cấp `select, insert, update` cho role
    `calltelemetry_screening`.
  - `internal/postgres/screening.go`: `LoadModes` / `SaveMode`.
- **`cmd/call-telemetry-backend/main.go`:** `openBlacklist` trả thêm `modes.Store` (PostgreSQL hoặc
  file); main tạo `Registry` từ đó.
- **Dashboard:**
  - Go: `internal/dashboard/blacklist.go` có 2 route chuyển tiếp mới.
  - Frontend:
    - `dashboard/src/modes.tsx` (panel, `ModeBadge`, `summarizeModes`)
    - `dashboard/src/api.ts`
    - `dashboard/src/features.tsx` (badge chế độ trên từng thẻ)
    - `dashboard/src/telemetry.tsx` (dòng "With monitored checks enforced")
- **E2E:**
  - `dashboard/e2e/telemetry.spec.ts`
  - `dashboard/e2e/start-telemetry-backend.mjs`: chạy backend thật với file trong thư mục tạm.
  - `dashboard/e2e/fixtures.ts`: fixture bắt lỗi JavaScript, dùng chung với `smoke.spec.ts`.
  - `dashboard/playwright.config.ts`: thêm project `telemetry`.
- **Demo và triển khai** (`examples/asterisk-demo/`):
  - `backend.config.json`: thêm `checks.modes`.
  - `package.sh` và `setup-database.sh`: thêm migration 007.
  - `TELEMETRY_SCHEMA.md`, `setup_backend.md`, `DEPLOY.md`.
- **k6:** `perf/backend.perf.json` đặt `attestation` ở chế độ monitor và để file chế độ trong `/tmp`.

## Vận hành

- **Không bắt buộc sửa cấu hình.** Thiếu `checks.modes` thì mọi check là `enforce`, đúng như trước F2.
- **Đặt mặc định:**

```json
"checks": { "budget_ms": 300, "timeout_ms": 150, "modes": { "via": "monitor", "duration": "off" } }
```

- **Thứ tự ưu tiên:** chế độ đổi trên dashboard được lưu lại và **thắng** giá trị trong
  `checks.modes`. Muốn quay về mặc định thì chọn lại giá trị đó trên dashboard. Cột "Default" của
  panel cho biết giá trị mặc định.
- **Có PostgreSQL:** **phải chạy lại `setup-database.sh`** sau khi cài bản này. Script chỉ áp các
  migration còn thiếu, ở đây là `007_check_modes.sql`. Nếu thiếu bảng, backend dừng ngay lúc khởi
  động và báo lỗi, thay vì chạy với chế độ sai.
- **Không có PostgreSQL:** lựa chọn nằm ở `/opt/call-telemetry/config/check-modes.json`. File này
  được tạo ở lần đổi đầu tiên.

## Kiểm chứng

**Test tự động** (mô tả từng test trong [docs/testing.md](../testing.md)):
- **Unit:** pass, coverage 48,3% (F1: 47,0%). Package `modes` và `jsonfile` mới có test riêng.
- **Integration** (`-race`): 231 test và subtest pass, 0 skip. `TestScreeningStorage` chạy migration 007 trên PostgreSQL
  thật, chỉ với quyền mà migration cấp.
- **E2E:** 6/6 pass. 2 test mới chạy dashboard ghép với backend thật:
  - Chọn chế độ trên UI làm đổi thẻ và được lưu ở backend.
  - Cuộc gọi từ số trong blacklist khi check đang monitor ra `allow` với 0 điểm, kèm
    `monitor_decision: warning`, và dashboard hiện đúng điều đó.
- **Test đáng chú ý:** `TestCheckModeOffSkipsTheCheck` chạy với một Redis giả bị treo. Khi 2 check
  Redis ở chế độ `off`, quyết định ra ngay, không chờ timeout. Điều đó chứng minh check `off` thật sự
  không gọi Redis.

**Hiệu năng:**
- k6 ở 100 cuộc gọi/giây, có 1 check ở chế độ monitor: p95 `start` = 1,20 ms, p99 = 1,48 ms, 0% lỗi
  ([chi tiết](../perf/2026-12-14-f2-check-modes.md)).
- Tức là không chậm đi so với F1 (1,14 ms).

**Chạy thật trên VM** `vm-asterisk` (Asterisk 20.6 + SIPp, PostgreSQL bật):
- Đã cài `call-telemetry-backend`, `dashboard-api` và bản build dashboard mới. Bản cũ giữ lại dạng
  `.bak-20261214091016`.
- Đã áp migration 007.
- Đổi chế độ qua `PUT /v1/check-modes` rồi gọi bằng SIPp qua Asterisk thật. Kết quả đọc từ lịch sử
  cuộc gọi trong PostgreSQL:

| Chế độ | Kịch bản | Kết quả |
| --- | --- | --- |
| `number_blacklist` monitor | `blacklisted.csv` (10991) | `allow`, 0 điểm, `NUMBER_BLACKLIST_MATCH:monitor`, `monitor_decision` `warning` (100) |
| thêm `via` monitor | 8b `via-spoofed.csv` | `allow`, 0 điểm, 3 finding Via đều `:monitor`, `monitor_decision` `verify` (40) |
| thêm `call_rate`, `device_instance` off | `clean.csv` | `allow`, `checks` ghi `call_rate=off device_instance=off` |
| thêm `duration` monitor | `short-duration.csv` | `ABNORMAL_DURATION:monitor`, 0 điểm, `monitor_decision` `allow` (10) |
| tất cả về enforce | `blacklisted.csv` | `warning`, 100 điểm, finding không có `mode` (như trước F2) |

- **Sau restart:** đặt `via` monitor rồi restart backend, chế độ vẫn còn (đọc lại từ
  `screening_check_modes`).
- **Dashboard chưa đăng nhập:** gọi `/api/dashboard/check-modes` bị từ chối 401.
- **Dọn dẹp:** đã xóa 5 cuộc gọi thử và các dòng chế độ đã lưu. VM trở lại trạng thái mọi check là
  `enforce`, theo cấu hình.

## Giới hạn và việc còn lại

- Chế độ áp dụng cho cả backend, không theo từng trunk hay nguồn gọi.
- Trang Telemetry vẫn hiện danh sách finding dạng JSON. Finding monitor chỉ phân biệt được qua
  trường `mode`; giao diện giải thích rõ hơn thuộc F9.
- Khi bật lại `call_rate` sau một thời gian `off`, bộ đếm bắt đầu từ cửa sổ trống. Vì vậy trong
  `window_seconds` đầu tiên có thể không phát hiện được tần suất cao.

## Lịch sử

- 2026-12-14: tạo.
