# 0001. Chia call-telemetry-backend thành một thư mục cho mỗi logic

- **Trạng thái:** Hoàn tất
- **Commit:** nằm trong commit của feature [0001](../features/0001-third-party-blacklists.md)
- **Ngày:** 2026-12-14

## Bối cảnh

`internal/telemetrybackend` từng là một package phẳng với 25 file: blacklist, nguồn bên thứ ba, giới
hạn tần suất, verstat, User-Agent, thời lượng cuộc gọi, gửi báo cáo, engine và HTTP API nằm chung một
chỗ. Code của các logic gọi thẳng field nội bộ của nhau, nên khó biết một feature gồm những file nào
và sửa một chỗ dễ ảnh hưởng chỗ khác.

## Quyết định

Mỗi logic có thư mục (package Go) riêng. Thư mục gốc chỉ còn phần ghép nối.

| Thư mục | Logic | Kiểu chính |
| --- | --- | --- |
| `internal/telemetrybackend/` | Engine chạy các check cho một cuộc gọi, chấm điểm, HTTP API, cấu hình | `Engine`, `Config`, `Verdict` |
| `lists/` | Blacklist, allowlist, chuẩn hóa số, lưu file JSON, mạng của nguồn bên thứ ba trong bộ nhớ | `lists.Blacklist`, `lists.EntryStore` |
| `feeds/` | Danh mục nguồn bên thứ ba, tải an toàn, xem trước, CSV, import, tự cập nhật, `public_feed_url` | `feeds.Manager`, `feeds.Store`, `feeds.Catalog` |
| `ratelimit/` | Đếm cuộc gọi theo số gọi và IP, đếm số gọi khác nhau theo thiết bị (Redis) | `ratelimit.Limiter`, `ratelimit.InstanceGuard` |
| `verstat/` | Đọc header verstat và P-Attestation-Indicator (không phải xác minh mật mã) | `verstat.Classify`, `verstat.ClassifyAttestation` |
| `useragent/` | So User-Agent với mẫu công cụ quét | `useragent.Matcher` |
| `duration/` | Cuộc gọi quá ngắn hoặc quá dài | `duration.Policy` |
| `reporting/` | Gửi kết quả lên dashboard và các URL bên thứ ba, không chặn cuộc gọi | `reporting.Client`, `reporting.Event` |

Tên kiểu được rút gọn theo tên package (`feeds.Manager` thay cho `FeedManager`, `verstat.Classify` thay
cho `ClassifyVerStat`). Hành vi, API HTTP, cấu hình và dữ liệu không đổi.

## Quy tắc từ nay

- **Mỗi check hoặc logic mới là một thư mục mới** dưới `internal/telemetrybackend/`, có test riêng.
  Engine ở thư mục gốc chỉ gọi nó và ghi kết quả vào `Verdict`.
- **Chiều phụ thuộc:**
  - Package con không import thư mục gốc.
  - Package con chỉ import nhau khi logic thật sự phụ thuộc. Hiện chỉ có `feeds` dùng `lists`.
  - Bộ lưu trữ PostgreSQL (`internal/postgres/screening.go`) chỉ import `lists` và `feeds`.
- **Thông tin chia sẻ phải được export rõ ràng,** không đọc field nội bộ của package khác. Ví dụ
  `ListedEntry.Points`, `Blacklist.AddNumberTo`, `lists.ValidCountryCode`.
- **Điểm số của từng mã phát hiện** vẫn ở một bảng duy nhất trong `event.go`, để thấy toàn cảnh cách
  chấm điểm.

## Hệ quả

- **Gói code theo feature:** một feature mới thường chỉ cần thêm một thư mục và vài dòng trong
  `handler.go`.
- **Đổi tên kiểu khi sửa code cũ:** ai dùng tên cũ cần đổi theo bảng trên. Hiện chỉ có
  `cmd/call-telemetry-backend` và `internal/postgres` dùng, cả hai đã được cập nhật.
- **Dashboard và PostgreSQL giữ nguyên:** `internal/dashboard` và `internal/postgres` vẫn tổ chức theo
  lớp (API, lưu trữ). Chia hai phần đó là một thay đổi riêng nếu cần.

## Kiểm chứng

- `go vet ./...` sạch.
- `go test ./...` đạt.
- Test các thư mục trong `internal/telemetrybackend` chạy 10 lần liên tiếp đều đạt.
- `TestScreeningStorage` và `TestConsoleStorage` đạt trên PostgreSQL 16 thật, chạy trong một container
  tạm trên VM. Import 130.000 mạng mất khoảng 0,6 giây.
- Binary backend mới được triển khai lên VM `vm-asterisk`:
  - Ba nguồn tự nạp lại: 393, 1.756 và 128.153 mục.
  - IP `1.10.16.1` (Spamhaus) có `SOURCE_IP_FEED_MATCH` 40 điểm, cộng User-Agent ra 60 (`verify`).
  - Một IP trong danh sách xác nhận tay ra 100 (`warning`).
  - Cả hai cuộc gọi được ghi vào lịch sử.
- Bản backend cũ trên VM được giữ ở `call-telemetry-backend.bak-<thời gian>`.
