# Changelog

Mọi thay đổi đáng chú ý của dự án. Mỗi feature (một commit) thêm một mục vào **Chưa phát hành**;
chi tiết nằm trong file `docs/features/` hoặc `docs/architecture/` được dẫn link.

## [Chưa phát hành]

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
