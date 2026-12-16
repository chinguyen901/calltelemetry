# 2026-12-15. F3: rule call rate tổng quát

- **Commit:** feature F3
- **Máy:** giống [baseline](2026-12-14-call-path-baseline.md) (laptop dev, Docker trong WSL, k6 2.4.0)
- **Tải:** 100 cuộc gọi/giây trong 1 phút (6.001 cuộc gọi = 12.002 request)
- **Cấu hình:** [perf/backend.perf.json](../../perf/backend.perf.json): 3 rule mặc định sinh từ
  `rate_limit`/`instance_fraud`, bộ đếm Redis

| Chỉ số | Baseline F0 | F2 | F3 |
| --- | --- | --- | --- |
| `start` trung bình / trung vị | 0,75 / 0,71 ms | 0,76 / 0,72 ms | 0,71 / 0,69 ms |
| `start` p90 / p95 / p99 | 1,01 / 1,13 / 1,58 ms | 1,11 / 1,20 / 1,48 ms | 0,90 / 0,99 / 1,23 ms |
| `start` tối đa | 23,8 ms | 25,3 ms | 36,4 ms |
| Tỉ lệ lỗi | 0% | 0% | 0% |

## Nhận xét

- Nhanh hơn F2 một chút: mọi rule giờ được đếm trong **một** lần gọi Redis (một script Lua). Trước
  đây cần 2 lần, một cho số gọi/IP và một cho thiết bị.
- Mức tối đa 36 ms là một lần duy nhất, vẫn dưới ngân sách 50 ms.
- Một lần đo trước đó bị trùng với lúc chạy unit test trên cùng máy, cho p95 1,52 ms. Kết quả đó bị
  loại vì không đo riêng.
