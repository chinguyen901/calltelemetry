# 2026-12-14. F1: check chạy song song

- **Commit:** feature F1
- **Máy:** giống [baseline](2026-12-14-call-path-baseline.md) (laptop dev, Docker trong WSL, k6 2.4.0)
- **Tải:** 100 cuộc gọi/giây trong 1 phút (6.001 cuộc gọi = 12.002 request)

| Chỉ số | Baseline F0 | F1 |
| --- | --- | --- |
| `start` trung bình / trung vị | 0,75 / 0,71 ms | 0,78 / 0,70 ms |
| `start` p90 / p95 / p99 | 1,01 / 1,13 / 1,58 ms | 1,00 / 1,14 / 1,65 ms |
| `start` tối đa | 23,8 ms | 33,3 ms |
| Tỉ lệ lỗi | 0% | 0% |

## Nhận xét

- Không chậm đi. Với Redis nhanh, 2 lượt gọi Redis vốn chỉ tốn khoảng 1 ms, nên chạy song song không
  làm tăng tốc thấy rõ.
- Giá trị thật của F1 là **giới hạn trên**: Redis chậm hay treo cũng không giữ quyết định quá
  `budget_ms`. Điều này được chứng minh bằng test, vì k6 không đo được.
- Mức tối đa 33 ms là một lần duy nhất, vẫn dưới ngân sách 50 ms. Lần sau nên đo thêm để biết đó có
  phải nhiễu không.
- Lần đo này, Via mẫu của k6 còn thiếu `branch`, nên mọi cuộc gọi đều có thêm `VIA_MALFORMED`. Điều
  đó không ảnh hưởng thời gian. Script đã được sửa sau lần đo.
