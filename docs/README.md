# Theo dõi feature và thay đổi kiến trúc

Mỗi feature mới và mỗi thay đổi kiến trúc đều phải có một file Markdown ở đây, viết **trong cùng
commit** với code. File ghi lại cái gì đã làm, vì sao, nằm ở đâu, đã kiểm chứng thế nào và còn thiếu gì.

| Thư mục | Dùng cho |
| --- | --- |
| [features/](features/) | Một khả năng mới cho người dùng hoặc vận hành (check mới, trang dashboard mới, nguồn dữ liệu mới). |
| [architecture/](architecture/) | Quyết định kiến trúc (ADR): thay đổi cấu trúc code, ranh giới package, lưu trữ, công cụ hoặc cách triển khai. |
| [perf/](perf/README.md) | Kết quả đo hiệu năng cho feature nằm trên đường xử lý cuộc gọi. |

Cách chạy test và mục đích từng test: [testing.md](testing.md). Mỗi feature cũng thêm một mục vào
[CHANGELOG.md](../CHANGELOG.md).

Đặt tên `NNNN-ten-ngan.md`, đánh số tăng dần trong từng thư mục. Khi một feature được sửa tiếp, cập
nhật file cũ (mục **Lịch sử**) thay vì tạo file mới.

## Danh sách

### Feature

| Số | Tên | Trạng thái |
| --- | --- | --- |
| [0001](features/0001-third-party-blacklists.md) | Blacklist bên thứ ba, lưu PostgreSQL, đăng nhập, lịch sử cuộc gọi | Hoàn tất |
| [0002](features/0002-foundation-testing.md) | F0 Nền tảng: test đầy đủ, CI, changelog, e2e, đo hiệu năng | Hoàn tất |
| [0003](features/0003-concurrent-checks-and-via.md) | F1 Engine đánh giá: check song song có timeout, check Via | Hoàn tất |
| [0004](features/0004-check-modes.md) | F2 Chế độ Off / Monitor / Enforce cho từng check | Hoàn tất |
| [0005](features/0005-call-rate-rules.md) | F3 Rule call rate tổng quát, sửa trên dashboard, bộ đếm Redis hoặc in-memory | Hoàn tất |

### Kiến trúc

| Số | Tên | Trạng thái |
| --- | --- | --- |
| [0001](architecture/0001-backend-feature-folders.md) | Chia call-telemetry-backend thành một thư mục cho mỗi logic | Hoàn tất |
| [0002](architecture/0002-go-test-stack.md) | Giữ Go và chọn bộ công cụ test tương ứng | Hoàn tất |

## Mẫu cho feature

```markdown
# NNNN. Tên feature

- **Trạng thái:** Đang làm | Hoàn tất | Tạm dừng
- **Commit:** <hash, điền khi commit>
- **Ngày:** YYYY-MM-DD

## Mục tiêu
Vấn đề cần giải quyết và ai dùng.

## Phạm vi
Có gì, và cố ý không có gì.

## Thiết kế
Luồng xử lý, quyết định chính và lý do.

## Code và dữ liệu
Thư mục, file, migration, bảng, API, cấu hình mới.

## Vận hành
Cách bật, cấu hình, quyền cần có.

## Kiểm chứng
Test tự động (thêm mô tả vào testing.md), Playwright nếu có UI, k6 nếu nằm trên đường cuộc gọi
(docs/perf/), và những gì đã chạy thật (ở đâu, kết quả).

## Giới hạn và việc còn lại

## Lịch sử
- YYYY-MM-DD: thay đổi gì.
```

## Mẫu cho thay đổi kiến trúc (ADR)

```markdown
# NNNN. Tên thay đổi

- **Trạng thái:** Đề xuất | Hoàn tất | Thay thế bởi NNNN
- **Commit:** <hash>
- **Ngày:** YYYY-MM-DD

## Bối cảnh
## Quyết định
## Phương án đã cân nhắc
## Quy tắc từ nay
## Hệ quả
## Kiểm chứng
```
