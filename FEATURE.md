# Tình trạng feature F0–F14

So sánh danh sách feature F0–F14 với code hiện tại trên nhánh `feature`.
Cập nhật lần cuối: 2026-12-14.

## Tóm tắt

- **Hoàn tất theo Definition of Done:** 4/15 (F0, F1, F2, F3)
- **Gần xong:** 1 (F4)
- **Một phần:** 6 (F6, F7, F9, F10, F13, F14)
- **Chưa bắt đầu:** 4 (F5, F8, F11, F12)

**Lưu ý:** danh sách giả định Python (FastAPI, pytest, Playwright, k6), nhưng dự án hiện tại viết bằng
**Go + React** và dùng `go test`.

## Bảng chi tiết

| ID | Feature | Mức độ | Đã có | Còn thiếu |
| --- | --- | --- | --- | --- |
| F0 | Nền tảng | **Xong** (2026-12-14) | Giữ Go ([ADR 0002](docs/architecture/0002-go-test-stack.md)); test cho mọi package, `scripts/test.ps1`/`test.sh` (unit, integration với PostgreSQL + Redis tạm thời, e2e), Playwright, k6 + `docs/perf/`, CI GitHub Actions, `CHANGELOG.md`, mẫu ADR, [docs/testing.md](docs/testing.md) | Docker image: để sau khi xong toàn bộ feature (nhánh `backup/docker-4d11f5f`); CI chưa chạy vì chưa push |
| F1 | Engine đánh giá | **Xong** (2026-12-14) | 8 check (số gọi, IP, verstat, attestation, User-Agent, **Via**, tần suất, thiết bị) chạy **song song**, timeout riêng từng check + ngân sách chung, `timeout`/`failed` không chặn quyết định; duration ở cuối cuộc gọi; chấm điểm, ra `alert_lvl` ([0003](docs/features/0003-concurrent-checks-and-via.md)) | — |
| F2 | Off/Monitor/Enforce | **Xong** (2026-12-14) | Mỗi check của backend Asterisk (gồm `duration`) có chế độ `off` / `monitor` / `enforce`; mặc định trong `checks.modes`, đổi lúc chạy trên dashboard (operator, có nhật ký), lưu PostgreSQL hoặc file; monitor ghi finding không tính điểm và cho biết quyết định "nếu enforce" ([0004](docs/features/0004-check-modes.md)). Pipeline SBC vẫn có cờ bật/bắt buộc theo trunk | Chế độ theo từng trunk/nguồn gọi (backend Asterisk không có khái niệm trunk) |
| F3 | Rule call rate | **Xong** (2026-12-15) | Rule tổng quát (dimension, distinct, window, threshold, điểm, mã, chế độ riêng) cho `caller`/`called`/`source_ip`/`sip_instance`/`user_agent`; sửa trên dashboard, lưu PostgreSQL hoặc file; bộ đếm Redis hoặc in-memory; cấu hình cũ sinh 3 rule mặc định ([0005](docs/features/0005-call-rate-rules.md)) | Rule theo trunk, theo dải IP hoặc tiền tố số |
| F4 | Blacklist bên thứ ba | Gần xong | Chọn nguồn, tự cập nhật theo lịch, CSV, xem trước số mục thêm/gỡ, thay toàn bộ trong một transaction, có UI (`docs/features/0001-third-party-blacklists.md`) | Bảng staging riêng, rollback về bản import trước |
| F5 | Tra thông tin IP | Chưa | — | Toàn bộ |
| F6 | Giả lập cuộc gọi | Một phần | Kịch bản SIPp, `cmd/sipp-lab`, `run-all-checks.sh`; gọi thẳng `POST /v1/events/start` được mà không cần Asterisk | Nút trên UI, lệnh CLI chỉnh tốc độ |
| F7 | Gửi alert sang dashboard của Hợp | Một phần | `additional_report_urls` gửi JSON, không chặn cuộc gọi | Retry, schema đã chốt, contract test |
| F8 | Config-as-code | Chưa | — | Toàn bộ |
| F9 | Giải thích cảnh báo | Một phần | Mỗi cuộc gọi có danh sách mã phát hiện và nguồn | Điểm của từng check (hiện chỉ nguồn bên thứ ba có), UI đang hiện JSON thô |
| F10 | Allowlist có hạn dùng | Một phần | Allowlist số và mạng, có UI | `expires_at` |
| F11 | Vòng phản hồi | Chưa | — | Toàn bộ |
| F12 | Replay / backtest | Chưa | Lịch sử cuộc gọi đã lưu, có thể làm dữ liệu | Toàn bộ chức năng |
| F13 | Observability | Một phần | `/healthz`, log JSON, trang Backend status | `/metrics`, `/readyz` cho backend, cảnh báo khi blacklist quá cũ |
| F14 | Dữ liệu cá nhân | Một phần | Lịch sử cuộc gọi tự xóa sau 90 ngày | Che số điện thoại trong log |

## Definition of Done (công cụ đã có từ F0)

- Unit + integration: `go test` qua `scripts/test.*`; mô tả từng test trong `docs/testing.md`
- Tài liệu: `docs/features/NNNN-*.md`, ADR trong `docs/architecture/`, một mục trong `CHANGELOG.md`
- Feature có UI: Playwright trong `dashboard/e2e/`
- Feature trên đường cuộc gọi: `scripts/perf.sh` (k6), ghi kết quả vào `docs/perf/`

## Cần quyết định trước khi làm tiếp

1. ~~Ngôn ngữ~~: đã chọn giữ Go khi làm F0 ([ADR 0002](docs/architecture/0002-go-test-stack.md)).
2. **Số feature trong docs:** dùng mã `F0–F14` cho thư mục `docs/features/`, thay cho `0001` hiện tại?

## Ngoài danh sách

- **Cuộc gọi từ Mỹ + dữ liệu FTC:** làm sau, dùng FTC API có key (file CSV bị chặn).
- **Docker image:** build sau khi xong toàn bộ feature.
