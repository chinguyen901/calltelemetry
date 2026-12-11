# 0001. Blacklist bên thứ ba, lưu PostgreSQL, đăng nhập và lịch sử cuộc gọi

- **Trạng thái:** Hoàn tất
- **Commit:** commit "Add third-party blacklists with PostgreSQL storage, sign-in and call history" trên nhánh `feature`
- **Ngày:** 2026-12-10 đến 2026-12-14

## Mục tiêu

Người vận hành chọn một blacklist IP của bên thứ ba ngay trên dashboard. Backend tải dữ liệu về, chuẩn
hóa thành CSV, cho xem trước, rồi import vào PostgreSQL để dùng khi chấm điểm cuộc gọi. Vì đây là sản
phẩm thật (không còn là demo), feature kèm theo:

- **Lưu bền:** dữ liệu nằm trong PostgreSQL.
- **Đăng nhập và phân quyền:** viewer, operator, admin.
- **Lịch sử cuộc gọi:** lưu trong PostgreSQL.
- **Allowlist:** dải IP nhà mạng và số của công ty được bỏ qua bước check blacklist.

## Phạm vi

**Có:**
- **Danh mục nguồn cố định:**

  | Nguồn | Điểm | Cập nhật | Hết hạn | Dùng thương mại |
  | --- | --- | --- | --- | --- |
  | blocklist.de SIP | 30 | mỗi giờ | 48 giờ | chưa xác nhận |
  | Spamhaus DROP | 40 | mỗi ngày | 7 ngày | cho phép, ghi nguồn |
  | VoIPBL | 10 | mỗi ngày | 7 ngày | chưa xác nhận |

- **Quy trình:** tải → xem trước (số mạng thêm, gỡ, bị loại) → tải CSV → import → tự cập nhật.
- **Allowlist số và mạng:** chỉ bỏ qua bước check blacklist. Các check khác vẫn chạy vì số gọi có thể
  bị giả mạo.
- **So khớp số:** `0987654321`, `84987654321` và `+84 987 654 321` được coi là cùng một số, theo
  `default_country_code`.
- **Tài khoản:** viewer chỉ xem, operator sửa danh sách và nguồn, admin quản lý tài khoản. Mọi thay đổi
  được ghi vào change log.
- **Lịch sử cuộc gọi:** mỗi cuộc gọi một dòng, mặc định giữ 90 ngày.

**Cố ý không có:**
- **URL nguồn do người dùng nhập:** không cho phép, để backend không bị lợi dụng truy cập máy tùy ý.
  Mỗi nguồn cần được xét điều khoản trước khi thêm.
- **Dataplane.org:** chỉ cho dùng phi thương mại.
- **Dữ liệu FTC (số Mỹ):** để thành feature riêng khi hệ thống nhận cuộc gọi Mỹ. File CSV của FTC chặn
  máy tự động, còn API cần key và trả 50 dòng mỗi lần.

## Thiết kế

```
Dashboard ──(operator)──▶ dashboard-api ──proxy──▶ call-telemetry-backend
                                                     feeds.Manager
                                                       tải HTTPS (chặn IP nội bộ, giới hạn 8 MiB)
                                                       → parse, loại mạng đặc biệt và mạng quá rộng
                                                       → bản xem trước trong bộ nhớ (30 phút)
                                                       → import: thay toàn bộ nguồn trong một transaction
                                                     lists.Blacklist (tra cứu trong bộ nhớ)
                                                     PostgreSQL: screening_feeds, screening_feed_entries
```

**Quyết định chính:**
- **Nguồn bên thứ ba có điểm thấp hơn mục xác nhận tay.** Mục xác nhận tay được 100 điểm, nguồn bên thứ
  ba chỉ 10–40. Mã phát hiện riêng là `SOURCE_IP_FEED_MATCH` và cho biết nguồn nào khớp.
- **Nguồn có hạn dùng.** Nguồn ngừng cập nhật sẽ hết hạn và thôi ảnh hưởng tới cuộc gọi.
- **Tự cập nhật thận trọng.** Nếu bản tải mới mất quá nửa số mục, hệ thống giữ danh sách cũ và ghi lỗi.
  Tải lỗi thì thử lại sau 30 phút.
- **Import đúng bản đã xem trước.** Nếu import lỗi thì không có gì thay đổi.
- **Mạng nội bộ bị loại khi parse.** Ví dụ `127.0.0.0/8` và `10.0.0.0/8` bị loại, để không đánh dấu
  nhầm cuộc gọi nội bộ.

**Định dạng CSV** (`GET .../previews/{id}`):

```
kind,value,source,points,expires_at
network,1.10.16.0/20,spamhaus-drop,40,2026-12-21T03:01:28Z
```

## Code và dữ liệu

- **Backend** (một thư mục cho mỗi logic, xem [kiến trúc 0001](../architecture/0001-backend-feature-folders.md)):
  - `internal/telemetrybackend/feeds/`: danh mục, tải, quản lý.
  - `internal/telemetrybackend/lists/`: blacklist, allowlist, chuẩn hóa số.
  - `internal/telemetrybackend/listapi.go`: các route HTTP.
- **PostgreSQL:**
  - `internal/postgres/screening.go` + `migrations/005_screening.sql`: các bảng `screening_entries`,
    `screening_feeds`, `screening_feed_entries` và `screening_feed_events`, cùng role
    `calltelemetry_screening`.
  - `internal/postgres/console.go`, `internal/postgres/calls.go` + `migrations/006_dashboard_accounts.sql`:
    các bảng `dashboard_accounts`, `dashboard_sessions`, `dashboard_actions` và `screening_calls`, cùng
    role `calltelemetry_console`.
- **Dashboard API:**
  - `internal/dashboard/accounts.go`: đăng nhập, phân quyền tập trung ở `requiredRole`.
  - `internal/dashboard/blacklist.go`: proxy sang backend.
  - `cmd/dashboard-api`: `-history-days`, `-set-admin`, `-bind`, `-allow-host`.
- **Giao diện:**
  - `dashboard/src/lists.tsx`: panel nguồn bên thứ ba và allowlist.
  - `dashboard/src/account.tsx`: đăng nhập, trang Account.
- **API backend (cổng 9070):**
  - `GET/POST/DELETE /v1/allowlist`, `DELETE /v1/blacklist`
  - `GET /v1/feeds`
  - `POST /v1/feeds/{id}/preview`, `GET /v1/feeds/{id}/previews/{preview}`
  - `POST /v1/feeds/{id}/import`, `PUT /v1/feeds/{id}`, `DELETE /v1/feeds/{id}`

  Dashboard có cùng các route dưới `/api/dashboard/`.

## Vận hành

- **Biến môi trường:**
  - `SCREENING_DATABASE_URL` (backend): bật lưu PostgreSQL và nguồn bên thứ ba.
  - `DASHBOARD_CONSOLE_DATABASE_URL` (dashboard): bật đăng nhập và lịch sử cuộc gọi.
  - `DASHBOARD_INGEST_TOKEN` (cả hai, tối thiểu 32 ký tự): backend dùng token này để gửi kết quả cuộc
    gọi lên dashboard.
  - `DASHBOARD_BIND`, `DASHBOARD_ALLOW_HOST`: mở dashboard trên địa chỉ mạng nội bộ.
- **Cài đặt trên VM:** `examples/asterisk-demo/setup-database.sh` cài tất cả và tạo tài khoản `admin`.
  Hướng dẫn đầy đủ ở `examples/asterisk-demo/DEPLOY.md` và `setup_backend.md`.
- **Mạng công ty ký lại HTTPS:** cài CA của công ty vào VM, xem `DEPLOY.md`. Không tắt kiểm tra chứng chỉ.

## Kiểm chứng

- **Test tự động:**
  - `internal/telemetrybackend/feeds`: parse, xem trước, import, tự cập nhật, giữ danh sách cũ khi lỗi.
  - `internal/telemetrybackend/lists`: chuẩn hóa số, hết hạn.
  - `internal/telemetrybackend` (`api_test.go`): điểm của nguồn, allowlist, API.
  - `internal/dashboard`: phân quyền theo vai trò, tên host được phép.
  - `internal/postgres` (`screening_test.go`, `console_test.go`): chạy trên PostgreSQL 16 thật.
- **Chạy thật trên VM `vm-asterisk`:**
  - **10/12:** tải và import cả ba nguồn (187, 1.755 và 127.060 mục). Dữ liệu còn sau khi khởi động lại.
  - **11/12:** cuộc gọi SIP thật qua Asterisk từ một IP trong blocklist.de ra `verify`, 30 điểm. Tài
    khoản viewer bị từ chối khi thay đổi (403).
  - **10–14/12:** tự cập nhật chạy 4 ngày. blocklist.de cập nhật 87 lần, không lỗi. VoIPBL hết thời
    gian chờ 1 lần, giữ danh sách cũ và tự thử lại thành công.
  - **14/12:**
    - Tải Spamhaus được 1.756 mạng, CSV có 1.757 dòng (gồm dòng tiêu đề).
    - IP `1.10.16.1` ra `verify`, 40 điểm.
    - Dashboard mở ở `192.168.56.10:8090`.

## Giới hạn và việc còn lại

- **Dùng thương mại:** blocklist.de và VoIPBL chưa nói rõ có cho phép không. Cần hỏi bên cung cấp trước
  khi đưa vào sản phẩm.
- **Không mã hóa:** dashboard chưa có TLS, và API cổng 9070 của backend không có đăng nhập. Cả hai chỉ
  dùng trên loopback hoặc mạng nội bộ tin cậy.
- **Chỉ có nguồn IP:** chưa có nguồn số điện thoại bên thứ ba. FTC để sau.
- **Chưa hậu kiểm từ lịch sử:** chưa thể đưa số hoặc IP của một cuộc gọi vào blacklist ngay từ trang
  lịch sử cuộc gọi.
- **Docker để sau:** làm khi hoàn tất các feature. Bản thử nằm ở nhánh cục bộ `backup/docker-4d11f5f`.

## Lịch sử

- **2026-12-10:** nguồn bên thứ ba, lưu PostgreSQL, allowlist, chuẩn hóa số.
- **2026-12-11:** đăng nhập và phân quyền, lịch sử cuộc gọi.
- **2026-12-14:**
  - Dashboard có thể mở trên địa chỉ mạng nội bộ qua `dashboard.env`.
  - Backend được chia thành thư mục theo logic.
  - Thêm tài liệu theo dõi này.
