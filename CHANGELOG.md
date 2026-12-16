# Changelog

Mọi thay đổi đáng chú ý của dự án. Mỗi feature (một commit) thêm một mục vào **Chưa phát hành**;
chi tiết nằm trong file `docs/features/` hoặc `docs/architecture/` được dẫn link.

## [Chưa phát hành]

### Thêm
- F3 Rule call rate: check `call_rate` áp dụng một danh sách rule tổng quát — đếm cuộc gọi (hoặc số
  giá trị khác nhau) theo `caller`/`called`/`source_ip`/`sip_instance`/`user_agent` trong cửa sổ
  trượt, vượt `threshold` thì cộng `points` của rule dưới `code` của rule; mỗi rule có chế độ riêng.
  Sửa trên trang "Features & rules" (panel "Call rate rules", quyền operator) hoặc
  `GET/PUT/DELETE /v1/rate-rules`; lưu PostgreSQL (migration `008_rate_rules.sql`) hoặc
  `rate-rules.json`. Bộ đếm Redis hoặc in-memory (`rate_limit.counter`); không có Redis thì đếm
  trong bộ nhớ thay vì báo `unavailable`. ([0005](docs/features/0005-call-rate-rules.md))

### Thay đổi
- Check `device_instance` được gộp vào `call_rate` thành rule mặc định `INSTANCE_MULTIPLE_CALLERS`
  (cùng mã, điểm và ngưỡng); `checks.device_instance` không còn trong verdict. Cấu hình cũ
  (`rate_limit`, `instance_fraud`) vẫn chạy và sinh ra 3 rule mặc định. Bộ đếm Redis dùng key mới,
  nên số đếm bắt đầu lại từ 0 khi cập nhật.
- `/healthz` của backend có thêm `rate_counter`; `/v1/config` báo `rate_limit.counter` và số rule
  thay cho các ngưỡng cố định.

## 40b9d76 — 2026-12-14 (F2)

### Thêm
- F2 Off/Monitor/Enforce: mỗi check của backend Asterisk (8 check đầu cuộc gọi + `duration`) có chế
  độ `enforce` (tính điểm), `monitor` (chạy và ghi finding với `"mode": "monitor"` nhưng không tính
  điểm; verdict có `monitor_score`/`monitor_decision`) hoặc `off` (không chạy, không đếm Redis).
  Mặc định trong `checks.modes`; đổi lúc chạy trên trang "Features & rules" (quyền operator, có ghi
  nhật ký) hoặc `PUT /v1/check-modes/{check}`; lưu vào PostgreSQL (migration
  `007_check_modes.sql`) hoặc `check-modes.json`. Thẻ check hiện chế độ thật.
  ([0004](docs/features/0004-check-modes.md))

### Sửa
- Ghi file JSON của backend (blacklist, chế độ check) thử rename lại khi Windows tạm khóa file;
  trước đó `TestListAPI` thỉnh thoảng fail trên Windows.
- `scripts/test.ps1` chỉ dựa vào exit code của lệnh native; trước đó Windows PowerShell 5.1 dừng
  script khi pnpm ghi ra stderr lúc output bị bắt lại (log CI, chuyển hướng).

## 966af50 — 2026-12-14 (F1)

### Thêm
- F1 Engine đánh giá: 8 check đầu cuộc gọi của backend Asterisk chạy song song, mỗi check có timeout
  riêng (`checks.timeout_ms`, `checks.timeouts_ms`) trong ngân sách chung (`checks.budget_ms`).
  Check hết giờ hoặc lỗi được ghi `timeout`/`failed`, kèm `CHECK_INCOMPLETE` 0 điểm; `evaluation_ms`
  trong mỗi verdict. Check Via mới: `VIA_MALFORMED`, `VIA_TOO_MANY_HOPS`, `VIA_SOURCE_MISMATCH`,
  `VIA_HOP_BLACKLIST_MATCH` (`via.max_hops`). Kịch bản SIPp 8b.
  ([0003](docs/features/0003-concurrent-checks-and-via.md))

### Sửa
- Redis client của backend bật `ContextTimeoutEnabled`; trước đó timeout theo context bị bỏ qua.

## 08b6974 — 2026-12-14 (F0)

### Thêm
- F0 Nền tảng: unit test cho mọi package còn thiếu (detector, runner, sipparser, mtls, admin API,
  evaluation API, rate limit, cầu nối AGI, dashboard-api); `scripts/test.ps1` / `scripts/test.sh`
  chạy unit, integration (PostgreSQL + Redis tạm thời, `-race`, không cho skip) và e2e; Playwright
  cho dashboard; k6 cho đường cuộc gọi; CI GitHub Actions; `docs/testing.md`, `docs/perf/`.
  ([0002](docs/features/0002-foundation-testing.md), [ADR 0002](docs/architecture/0002-go-test-stack.md))

### Thay đổi
- `.gitattributes` giữ file `.go` ở LF trên Windows để `gofmt` cho cùng kết quả với CI.

## 811077e — 2026-12-14

### Thêm
- Blacklist bên thứ ba (blocklist.de, Spamhaus DROP, VoIPBL) chọn từ dashboard, xem trước, import vào
  PostgreSQL, tự cập nhật và hết hạn; allowlist; đăng nhập và phân quyền dashboard; lịch sử cuộc gọi.
  ([0001](docs/features/0001-third-party-blacklists.md))
- Dashboard phục vụ được trên địa chỉ mạng nội bộ (`-bind`, `-allow-host`).

### Thay đổi
- Backend chia một thư mục cho mỗi logic. ([ADR 0001](docs/architecture/0001-backend-feature-folders.md))
