# Theo dõi feature và thay đổi kiến trúc

Mỗi feature mới và mỗi thay đổi kiến trúc đều phải có một file Markdown ở đây, viết **trong cùng
commit** với code. File ghi lại cái gì đã làm, vì sao, nằm ở đâu, đã kiểm chứng thế nào và còn thiếu gì.

| Thư mục | Dùng cho |
| --- | --- |
| [features/](features/) | Một khả năng mới cho người dùng hoặc vận hành (check mới, trang dashboard mới, nguồn dữ liệu mới). |
| [architecture/](architecture/) | Thay đổi cấu trúc code, ranh giới package, lưu trữ hoặc cách triển khai mà không thêm khả năng mới. |

Đặt tên `NNNN-ten-ngan.md`, đánh số tăng dần trong từng thư mục. Khi một feature được sửa tiếp, cập
nhật file cũ (mục **Lịch sử**) thay vì tạo file mới.

## Danh sách

### Feature

| Số | Tên | Trạng thái |
| --- | --- | --- |
| [0001](features/0001-third-party-blacklists.md) | Blacklist bên thứ ba, lưu PostgreSQL, đăng nhập, lịch sử cuộc gọi | Hoàn tất |

### Kiến trúc

| Số | Tên | Trạng thái |
| --- | --- | --- |
| [0001](architecture/0001-backend-feature-folders.md) | Chia call-telemetry-backend thành một thư mục cho mỗi logic | Hoàn tất |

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
Test tự động, và những gì đã chạy thật (ở đâu, kết quả).

## Giới hạn và việc còn lại

## Lịch sử
- YYYY-MM-DD: thay đổi gì.
```

## Mẫu cho thay đổi kiến trúc

```markdown
# NNNN. Tên thay đổi

- **Trạng thái:** Đề xuất | Hoàn tất | Thay thế bởi NNNN
- **Commit:** <hash>
- **Ngày:** YYYY-MM-DD

## Bối cảnh
## Quyết định
## Quy tắc từ nay
## Hệ quả
## Kiểm chứng
```
