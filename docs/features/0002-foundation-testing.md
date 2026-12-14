# 0002. F0 — Nền tảng: test, CI, changelog, đo hiệu năng

- **Trạng thái:** Hoàn tất
- **Commit:** <hash, điền khi commit>
- **Ngày:** 2026-12-14

## Mục tiêu

Đưa mục F0 trong [FEATURE.md](../../FEATURE.md) lên mức đủ để các feature sau đạt Definition of Done:
- Có test cho mọi phần của dự án.
- Chạy toàn bộ bằng một lệnh.
- Có CI, CHANGELOG, ADR, e2e cho dashboard và đo hiệu năng cho đường cuộc gọi.

## Phạm vi

Có:
- **Unit test mới** cho các package trước đây chưa có test: detector, runner/chấm điểm, request,
  sipparser, mtls, admin API, quyền SBC, rate limit, cầu nối AGI, dashboard-api.
- **Script chạy test** cho Windows và Linux.
- **Test tích hợp tự dựng PostgreSQL/Redis**, có `-race`, không cho phép skip.
- **Playwright smoke test** cho dashboard.
- **k6** cho đường cuộc gọi.
- **CI** bằng GitHub Actions.
- **Tài liệu:** CHANGELOG, ADR, `docs/testing.md`, `docs/perf/`.

Cố ý không có:
- Docker image cho dự án (để sau khi xong toàn bộ feature).
- Unit test cho các `main.go` chỉ ghép nối cấu hình.
- Viết lại bằng Python (xem [ADR 0002](../architecture/0002-go-test-stack.md)).

## Thiết kế

Xem [ADR 0002](../architecture/0002-go-test-stack.md).

Tóm tắt: `go test` là nền chung. Test tích hợp chạy trong container `golang` cùng network với
PostgreSQL/Redis tạm thời. Windows gọi sang WSL để chạy bước này. CI gọi đúng các script trên.

## Code và dữ liệu

- **Test Go mới (13 file):**
  - `cmd/asterisk-agi/main_test.go`
  - `cmd/dashboard-api/main_test.go`
  - `internal/adminapi/adminapi_test.go`
  - `internal/detectors/{identity,peerauthorization,reputation,velocity}/detector_test.go`
  - `internal/evaluation/{request,runner}_test.go`
  - `internal/evaluationapi/access_test.go`
  - `internal/mtls/mtls_test.go`
  - `internal/sipparser/parser_test.go`
  - `internal/telemetrybackend/ratelimit/ratelimit_test.go`
- **Script:**
  - `scripts/test.sh`, `scripts/test.ps1`
  - `scripts/perf.sh`
  - `scripts/test-databases.sql`
- **Hạ tầng test:** `compose.test.yaml`, gồm các profile:
  - mặc định: postgres + redis
  - `runner`: go-test
  - `perf`: backend + k6
- **E2E:** `dashboard/playwright.config.ts`, `dashboard/e2e/smoke.spec.ts`, script `pnpm e2e`, devDependency
  `@playwright/test`.
- **Hiệu năng:** `perf/k6/call-path.js`, `perf/backend.perf.json`.
- **CI:** `.github/workflows/ci.yml`, gồm 3 job: unit, integration, e2e.
- **Tài liệu:**
  - `CHANGELOG.md`
  - `docs/testing.md`
  - `docs/perf/README.md`, `docs/perf/2026-12-14-call-path-baseline.md`
  - `docs/architecture/0002-go-test-stack.md`
  - mẫu ADR trong `docs/README.md`
- **`.gitattributes`:** thêm `*.go text eol=lf`.

Không có thay đổi nào trong code chạy thật.

## Vận hành

Xem [docs/testing.md](../testing.md). Tóm tắt:
- **Windows:** `.\scripts\test.ps1 all`
- **Linux:** `bash scripts/test.sh all`
- **Hiệu năng:** `bash scripts/perf.sh`

## Kiểm chứng

Ngày 2026-12-14, chạy `.\scripts\test.ps1 all` trên máy dev:

| Bước | Kết quả |
| --- | --- |
| Unit | 25 package pass, coverage 45,3% |
| Integration (`-race`) | 192 test và subtest pass, 0 skip |
| E2E (Chromium) | 4/4 pass |
| k6 (100 cuộc gọi/giây, 1 phút) | p95 `start` 1,13 ms, 0% lỗi ([chi tiết](../perf/2026-12-14-call-path-baseline.md)) |

Workflow CI chưa chạy, vì nhánh chưa được push lên GitHub.

## Giới hạn và việc còn lại

- Coverage còn thấp ở `internal/parserapi` (28,9%) và `internal/telemetrybackend/verstat` (37%).
- k6 mới đo trên laptop dev. Nên đo lại trên VM, với feed đã nạp.
- E2E dashboard chỉ chạy ở chế độ demo, chưa bật đăng nhập.

## Lịch sử

- 2026-12-14: tạo.
