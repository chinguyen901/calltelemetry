# Test các feature của call_telemetry_backend

`call_telemetry_backend` là service chạy các check chống gian lận cho mỗi cuộc gọi Asterisk
nhận được (qua AGI bridge), rồi báo kết quả lên dashboard. Tài liệu này chỉ nói về **cách
test từng feature** — cài đặt/deploy đầy đủ xem [README.md](README.md) hoặc
[DEPLOY.md](DEPLOY.md).

## Chạy nhanh

Trên máy có Asterisk + `call_telemetry_backend` + `sipp` (vd VM test):

```sh
cd examples/asterisk-demo
bash run-all-checks.sh
```

Script này tự gọi SIPp giả lập cho **cả 9 feature check**, in kết quả cuối ra console, và có
thể xem trực quan hơn ở dashboard — mở **Telemetry** (polls mỗi 4s) qua SSH tunnel:

```sh
ssh -L 8090:127.0.0.1:8090 <user>@<vm>   # rồi mở http://127.0.0.1:8090/telemetry
```

Muốn xem kết quả từng cuộc gọi qua API trực tiếp (không cần dashboard):

```sh
curl "http://127.0.0.1:8090/api/dashboard/telemetry?limit=200"
```

## Danh sách 10 feature check

| # | Feature | Kích hoạt khi nào | Finding code | Kịch bản trong `run-all-checks.sh` |
|---|---|---|---|---|
| 1 | Số điện thoại blacklist | Caller nằm trong blacklist (POST hậu kiểm `/v1/blacklist/numbers`) | `NUMBER_BLACKLIST_MATCH` | #9 (2 lượt: trước/sau khi blacklist) |
| 2 | IP nguồn blacklist | IP nguồn nằm trong 1 network đã blacklist (`/v1/blacklist/networks`) | `SOURCE_IP_BLACKLIST_MATCH` | #10 (2 lượt: trước/sau khi blacklist) |
| 3 | STIR/SHAKEN verstat | Header `X-VerStat` (hoặc `verstat=` nhúng trong `From`) là `TN-Validation-Failed` | `VERSTAT_FAILED` | #2 (header riêng), #3 (nhúng trong From) |
| 4 | User-Agent đáng ngờ | UA khớp mẫu quét (vd `friendly-scanner`) | `SUSPICIOUS_USER_AGENT` | #4 |
| 5 | Thời lượng cuộc gọi bất thường | Cuộc gọi kết thúc dưới `duration.min_seconds` (mặc định 1.5s) | `ABNORMAL_DURATION` | #5 |
| 6 | Call-rate theo số gọi | Cùng 1 số gọi quá `rate_limit.caller_limit` (mặc định 10) lần trong `window_seconds` (60s) | `CALLER_RATE_HIGH` | #11 |
| 7 | Call-rate theo IP nguồn | Cùng 1 IP gọi quá `rate_limit.ip_limit` (mặc định 30) lần trong 60s | `SOURCE_IP_RATE_HIGH` | #12 |
| 8 | Attestation gateway | `P-Attestation-Indicator: C` (thấp nhất, không xác thực) | `ATTESTATION_GATEWAY` | #6 |
| 9 | Device instance fraud | Cùng 1 thiết bị (`+sip.instance`) gọi với quá `instance_fraud.distinct_caller_limit` (mặc định 3) số khác nhau trong 60s | `INSTANCE_MULTIPLE_CALLERS` | #7 |
| 10 | Via headers | Hop Via mới nhất ghi 1 IP public khác IP gửi thật; quá `via.max_hops` (mặc định 5) hop; hop sai cú pháp/thiếu `branch`; hop cũ hơn nằm trong blacklist | `VIA_SOURCE_MISMATCH`, `VIA_TOO_MANY_HOPS`, `VIA_MALFORMED`, `VIA_HOP_BLACKLIST_MATCH` | #8b |

Kịch bản 6, 7 và 9 dùng 3 rule call rate mặc định. Từ F3, các rule này sửa được trên trang
"Features & rules" (panel "Call rate rules"), không cần restart. Ngưỡng cụ thể (có thể đổi trong `backend.config.json`): `rate_limit`, `instance_fraud` (hoặc `rate_rules`),
`duration`, `scoring.verify_at`/`warning_at` (điểm để quyết định `allow`/`verify`/`warning`).

Script còn có 2 kịch bản phụ không phải "check lỗi" mà là minh hoạ: #8 (Via-chain 2 hop hợp lệ,
`via: clear`, xem `normalized.via_count`) và #13 (1 cuộc gọi trúng 6 finding cùng lúc, để xem nhiều check chạy
song song trên cùng 1 request).

## Test thủ công 1 feature riêng lẻ

Mỗi dòng trong `run-all-checks.sh` chạy độc lập — copy đúng 1 dòng `sipp ...` ra chạy riêng
nếu chỉ muốn test 1 feature, không cần chạy cả file. Dữ liệu input (`SEQUENTIAL` + số/UA/verstat
giả) nằm trong `scenarios/*.csv`, sửa trực tiếp các file đó để đổi input test.

## Lưu ý

- Check #1/#2 (blacklist) theo kiểu "hậu kiểm": lần gọi đầu luôn sạch (`allow`), chỉ sau khi
  POST xác nhận gian lận thủ công thì lần gọi sau mới bị chặn — không có sẵn dữ liệu mẫu.
- Check #6/#7/#9 (rate limit, device instance) cần gọi **nhiều cuộc liên tiếp** mới kích hoạt
  (không fail ngay ở cuộc gọi đầu) — đúng theo thiết kế sliding-window.
- Asterisk + SIPp phải cùng host để test được check #2/#7 (cần giả IP nguồn tuỳ ý qua loopback,
  vd `127.0.0.2`) — SIPp chạy từ máy khác không giả được các IP này.
