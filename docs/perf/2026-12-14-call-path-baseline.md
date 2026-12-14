# 2026-12-14. Baseline đường cuộc gọi

- **Commit:** feature F0 (nền tảng test)
- **Máy:** laptop dev Windows 11, Docker trong WSL Ubuntu 24.04; backend chạy bằng `go run` trong
  container `golang:1.27.4-bookworm`, Redis 7.4 trong container, k6 2.4.0
- **Tải:** 100 cuộc gọi/giây trong 1 phút (6.000 cuộc gọi = 12.000 request)

| Chỉ số | Giá trị |
| --- | --- |
| `start` trung bình / trung vị | 0,75 ms / 0,71 ms |
| `start` p90 / p95 / p99 | 1,01 ms / 1,13 ms / 1,58 ms |
| `start` tối đa | 23,76 ms |
| Tỉ lệ lỗi HTTP | 0% (0/12.000) |
| Check k6 đạt | 100% |

## Nhận xét

- Còn dư rất xa so với ngân sách 50 ms. Gần như toàn bộ thời gian là một lượt gọi Redis (script Lua)
  cho rate limit và instance guard.
- Lần đo này chưa có PostgreSQL và chưa bật feed bên thứ ba, nên blacklist rỗng. Khi đo trên VM thật
  với 130.000 mạng từ feed, nên chạy lại để so sánh.
- Số liệu trên laptop dev chỉ để so sánh giữa các lần đo, không phải năng lực của server thật.
