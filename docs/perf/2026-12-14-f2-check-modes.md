# 2026-12-14. F2: chế độ Off / Monitor / Enforce

- **Commit:** feature F2
- **Máy:** giống [baseline](2026-12-14-call-path-baseline.md) (laptop dev, Docker trong WSL, k6 2.4.0)
- **Tải:** 100 cuộc gọi/giây trong 1 phút (6.001 cuộc gọi = 12.002 request)
- **Cấu hình:** [perf/backend.perf.json](../../perf/backend.perf.json), `attestation` ở chế độ
  `monitor`, các check khác `enforce`

| Chỉ số | Baseline F0 | F1 | F2 |
| --- | --- | --- | --- |
| `start` trung bình / trung vị | 0,75 / 0,71 ms | 0,78 / 0,70 ms | 0,76 / 0,72 ms |
| `start` p90 / p95 / p99 | 1,01 / 1,13 / 1,58 ms | 1,00 / 1,14 / 1,65 ms | 1,11 / 1,20 / 1,48 ms |
| `start` tối đa | 23,8 ms | 33,3 ms | 25,3 ms |
| Tỉ lệ lỗi | 0% | 0% | 0% |

## Nhận xét

- Không chậm đi. Chênh lệch p95 khoảng 0,06 ms, nằm trong mức nhiễu giữa các lần đo.
- Mỗi cuộc gọi, F2 chỉ thêm 9 lần đọc chế độ dưới một `RWMutex` (không I/O) và một vòng lọc finding.
- Đổi chế độ là thao tác hiếm, ghi xuống PostgreSQL hoặc file, và không nằm trên đường cuộc gọi.
- Lần đo này không có check nào ở chế độ `off`. Một check Redis ở chế độ `off` sẽ còn làm cuộc gọi
  nhanh hơn, vì bỏ được một lượt gọi Redis.
