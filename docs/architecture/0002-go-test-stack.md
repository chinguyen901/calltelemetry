# 0002. Giữ Go và chọn bộ công cụ test tương ứng

- **Trạng thái:** Hoàn tất
- **Commit:** <hash, điền khi commit>
- **Ngày:** 2026-12-14

## Bối cảnh

Danh sách feature F0–F14 ([FEATURE.md](../../FEATURE.md)) giả định FastAPI, pytest, Playwright và k6.
Dự án hiện tại viết bằng Go + React, đã chạy thật trên VM Asterisk. Feature 0001 cũng đã xong trên
nền đó. F0 cần một bộ test chạy được trên máy dev (Windows, Docker nằm trong WSL) và trên CI.

## Quyết định

1. **Giữ Go, không viết lại bằng Python.** Đổi "pytest" thành `go test` (unit và integration);
   giữ Playwright cho dashboard và k6 cho hiệu năng như danh sách yêu cầu.
2. **Test tích hợp dùng PostgreSQL/Redis tạm thời** từ [compose.test.yaml](../../compose.test.yaml):
   chạy trên tmpfs, xóa sau mỗi lần chạy. PostgreSQL ở chế độ `trust` vì test tự tạo role không mật
   khẩu. File này chỉ dùng image có sẵn, **không** build image cho dự án (Docker image vẫn để sau khi
   xong toàn bộ feature).
3. **`go test` chạy bên trong container** cùng network với database, không chạy qua cổng publish ra
   máy host. Trên máy dev, cả Windows lẫn WSL đều không vào được cổng Docker publish ra loopback.
   Chạy trong container cho cùng một kết quả ở mọi nơi.
4. **Chạy integration là không cho phép skip.** Nếu còn test nào bị skip (thiếu biến môi trường) thì
   cả lượt chạy fail.
5. **Script là nguồn duy nhất:** `scripts/test.sh` (Linux/WSL/CI) và `scripts/test.ps1` (Windows, gọi
   sang WSL cho bước integration). CI gọi đúng script đó, không có cách chạy thứ hai.
6. **`docs/architecture/` là thư mục ADR** của dự án. Mẫu có thêm mục *Phương án đã cân nhắc*.

## Phương án đã cân nhắc

- **Viết lại bằng FastAPI + pytest:** bỏ đi code đã chạy thật và feature 0001, không thêm khả năng
  mới nào. Không chọn.
- **testcontainers-go:** gọn trong code test, nhưng thêm dependency, và trên Windows vẫn vướng việc
  không vào được cổng Docker của WSL. Không chọn.
- **Dùng PostgreSQL trong `compose.yaml` chính:** database đó có dữ liệu và yêu cầu mật khẩu, còn test
  cần database rỗng và tự tạo role toàn cluster. Không chọn.

## Quy tắc từ nay

- Package mới phải có test `_test.go`. Test cần dịch vụ ngoài thì đọc URL từ biến
  `CALLTELEMETRY_*_TEST_*` và tự skip khi thiếu, rồi thêm biến đó vào service `go-test` trong
  `compose.test.yaml`.
- Mỗi test mới được thêm một dòng mô tả mục đích vào [docs/testing.md](../testing.md).
- Feature có giao diện thêm test Playwright vào `dashboard/e2e/`. Feature nằm trên đường cuộc gọi
  phải đo bằng k6 và ghi kết quả vào [docs/perf/](../perf/README.md).
- Mỗi feature thêm một mục vào [CHANGELOG.md](../../CHANGELOG.md).

## Hệ quả

- Lần chạy integration đầu tiên phải tải image `postgres:16`, `redis:7.4`, `golang:1.27.4-bookworm` và
  `grafana/k6:2.4.0`. Các lần sau dùng cache.
- File `.go` được ép LF trong `.gitattributes`, để `gofmt -l` trên Windows khớp với CI.

## Kiểm chứng

Ngày 2026-12-14, chạy `.\scripts\test.ps1 all` trên máy dev:
- **Unit:** pass.
- **Integration:** 192 test và subtest pass, 0 skip, có `-race`.
- **E2E:** 4/4 pass.

`bash scripts/perf.sh` đạt p95 = 1,13 ms. CI chưa chạy, vì nhánh chưa được push lên GitHub.
