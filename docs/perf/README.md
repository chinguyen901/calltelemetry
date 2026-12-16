# Đo hiệu năng

Feature nào nằm trên **đường xử lý cuộc gọi** (code chạy trong lúc Asterisk/SBC chờ quyết định) phải
đo hiệu năng trước khi coi là xong. Kết quả ghi thành một file `YYYY-MM-DD-ten.md` trong thư mục này,
và file feature trong `docs/features/` dẫn link tới nó.

## Ngân sách

| Đường | Chỉ số | Ngưỡng |
| --- | --- | --- |
| Backend Asterisk `POST /v1/events/start` | p95 / p99 | < 50 ms / < 100 ms |
| Mọi request trong lần đo | tỉ lệ lỗi | < 1% |

Ngưỡng này nằm trong `thresholds` của [perf/k6/call-path.js](../../perf/k6/call-path.js). k6 trả mã lỗi
nếu vượt ngưỡng.

## Cách chạy

```bash
bash scripts/perf.sh                     # 100 cuộc gọi/giây trong 1 phút
RATE=300 DURATION=2m bash scripts/perf.sh
```

- Script dựng Redis và backend thật trong container ([compose.test.yaml](../../compose.test.yaml),
  profile `perf`, cấu hình [perf/backend.perf.json](../../perf/backend.perf.json)), rồi cho k6 bắn tải
  qua network nội bộ.
- Mỗi cuộc gọi gồm `start` rồi `end`, dùng 5.000 số gọi và 1.000 IP ngẫu nhiên.
- Tóm tắt k6 nằm ở `.cache/perf-summary.txt`.
- Không chạy vào hệ thống thật. Muốn đo trên VM thì chạy k6 với `BASE_URL=http://<vm>:9070` trên
  một máy khác.

## Mẫu ghi kết quả

```markdown
# YYYY-MM-DD. Tên lần đo

- **Commit:** <hash>
- **Máy:** CPU, RAM, nơi chạy
- **Tải:** RATE, DURATION

| Chỉ số | Giá trị |
| --- | --- |
| p50 / p95 / p99 start | |
| Tỉ lệ lỗi | |

## Nhận xét
```

## Danh sách

| Ngày | Lần đo | p95 start |
| --- | --- | --- |
| 2026-12-14 | [Baseline đường cuộc gọi](2026-12-14-call-path-baseline.md) | 1,13 ms |
| 2026-12-14 | [F1: check chạy song song](2026-12-14-f1-concurrent-checks.md) | 1,14 ms |
| 2026-12-14 | [F2: chế độ Off / Monitor / Enforce](2026-12-14-f2-check-modes.md) | 1,20 ms |
| 2026-12-15 | [F3: rule call rate tổng quát](2026-12-15-f3-call-rate-rules.md) | 0,99 ms |
