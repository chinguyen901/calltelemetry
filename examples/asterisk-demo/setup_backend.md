# Setup: gắn call-telemetry (backend + dashboard) vào một Asterisk server có sẵn

Hướng dẫn ngắn gọn cho đúng 1 việc: bạn **đã có** một server chạy Asterisk (với trunk/endpoint
thật của riêng bạn), và muốn gắn thêm 2 service của repo này vào — `call-telemetry-backend`
(chạy các check: blacklist, verstat, rate-limit, duration, user-agent) và `dashboard-api` (UI xem
kết quả) — **mà không đụng tới cấu hình SIP thật đang chạy**.

Đã verify end-to-end trên Ubuntu + Asterisk 20.6.0 (gói `asterisk` từ apt), xem phần
[Đã test thật](#đã-test-thật-trên-vm) ở cuối file.

## Việc không cần làm

Bỏ qua hoàn toàn `asterisk/pjsip.conf` và `asterisk/extensions.conf` trong gói — đó là cấu hình
demo cho SIPp gọi qua loopback, **không áp dụng vào server thật**. `install.sh` cũng không tự
copy 2 file này vào `/etc/asterisk/`, chỉ để lại dưới dạng `*.reference` cho bạn đọc tham khảo.

## 1. Chuẩn bị trên dev machine: build gói

```sh
# Nếu build từ máy không phải Linux (Windows/macOS), chỉ định rõ target:
GOOS=linux GOARCH=amd64 bash examples/asterisk-demo/package.sh
```

Ra `dist/call-telemetry-package/` — 3 binary tĩnh (`call-telemetry-backend`, `call-telemetry-agi`,
`dashboard-api`), không cần Go/Node ở VM đích.

Copy sang server:

```sh
scp -r dist/call-telemetry-package <user>@<server>:/tmp/call-telemetry-package
```

## 2. Trên server: cài Redis (nếu chưa có) rồi chạy install.sh

```sh
sudo apt-get install -y redis-server
sudo systemctl enable --now redis-server

cd /tmp/call-telemetry-package
sudo ./install.sh
```

`install.sh` làm, **không đụng gì tới pjsip.conf/extensions.conf thật**:
- copy binary vào `/opt/call-telemetry`, tạo user hệ thống `call-telemetry`
- copy `call-telemetry-agi` vào agi-bin của Asterisk (lấy từ `grep astagidir /etc/asterisk/asterisk.conf`,
  mặc định Debian/Ubuntu là `/usr/share/asterisk/agi-bin`; nếu khác, chạy
  `AGI_BIN_DIR=... sudo -E ./install.sh`)
- cài + bật 2 systemd service: `call-telemetry-backend`, `call-telemetry-dashboard`

An toàn để chạy lại nhiều lần (ví dụ sau khi update code) — nó tự dừng service cũ trước khi ghi
đè binary.

## 3. Config để apply vào Asterisk thật — chỉ thêm 2 dòng AGI

Không copy file nào cả, chỉ sửa tay `extensions.conf` hiện có của bạn.

**Backup trước:**
```sh
sudo cp /etc/asterisk/extensions.conf /etc/asterisk/extensions.conf.bak-$(date +%Y%m%d)
```

**Thêm `AGI(call-telemetry-agi,start)` làm bước đầu tiên** trong context đang nhận inbound call
thật (context đó lấy từ `context=...` của endpoint/trunk trong `pjsip.conf` — không phải context
demo `[from-sipp]`):

```ini
exten => _X.,1,AGI(call-telemetry-agi,start)
 same => n,...                      ; dialplan hiện tại của bạn tiếp tục từ đây, không đổi gì
```

**Thêm `AGI(call-telemetry-agi,end)` vào extension hangup `h`** của cùng context đó — nếu context
đã có sẵn `h` extension (dọn dẹp, ghi CDR...), **nối thêm priority**, đừng xoá:

```ini
exten => h,1,NoOp(cleanup hiện có của bạn)
 same => n,AGI(call-telemetry-agi,end)
```

Nếu dialplan của bạn dùng hangup handler kiểu mới (`Set(CHANNEL(hangup_handler_push)=...)` thay vì
extension `h` trực tiếp), thêm `AGI(call-telemetry-agi,end)` vào subroutine đó, trước `Return()`.

**Reload:**
```sh
sudo asterisk -rx "dialplan reload"
sudo asterisk -rx "dialplan show <context-của-bạn>"   # xác nhận thấy 2 dòng AGI
```

`AGI(...)` là lệnh đồng bộ (chờ HTTP POST xong, timeout tối đa 2s) mới trả quyền điều khiển lại
cho dialplan — không chặn/bẻ gãy luồng gọi thật.

## 4. Config của `call-telemetry-backend`

File: `/opt/call-telemetry/config/backend.config.json` (cài sẵn từ gói, sửa rồi restart service):

```json
{
  "listen_address": "127.0.0.1:9070",
  "redis_address": "127.0.0.1:6379",
  "dashboard_url": "http://127.0.0.1:8090/api/dashboard/telemetry",
  "additional_report_urls": [],
  "default_country_code": "84",
  "blacklist": {
    "file": "blacklist.json",
    "public_feed_url": "",
    "refresh_seconds": 3600
  },
  "rate_limit": { "window_seconds": 60, "caller_limit": 10, "ip_limit": 30 },
  "duration": { "min_seconds": 1.5, "max_seconds": 0 },
  "user_agent": { "patterns": [] },
  "via": { "max_hops": 5 },
  "checks": { "budget_ms": 300, "timeout_ms": 150, "timeouts_ms": {}, "modes": {} }
}
```

- `rate_limit` + `instance_fraud`: tạo ra 3 rule call rate mặc định (số gọi, IP nguồn, thiết bị).
  Muốn tự định nghĩa thì thay bằng mảng `rate_rules` (xem `TELEMETRY_SCHEMA.md`), hoặc sửa trực tiếp
  trên trang "Features & rules" → "Call rate rules" (lưu vào PostgreSQL hoặc `rate-rules.json`).
  `rate_limit.counter`: `"redis"` hoặc `"memory"`; để trống thì dùng Redis khi có `redis_address`,
  nếu không thì đếm trong bộ nhớ (mất khi restart).
- `rate_limit`/`duration`: ngưỡng demo rất thấp để test nhanh — **chỉnh lại theo traffic thật**
  trước khi dùng nghiêm túc (vd `caller_limit`/`ip_limit` cao hơn, `min_seconds` tuỳ loại hình gọi).
- `checks`: các check đầu cuộc gọi chạy **song song**. Mỗi check có tối đa `timeout_ms` ms
  (chỉnh riêng từng check bằng `timeouts_ms`, vd `{"call_rate": 250}`). Cả lượt check không quá
  `budget_ms` ms (tối đa 1500, vì AGI chỉ chờ backend 2 giây). Check hết giờ được ghi là `timeout`,
  có finding `CHECK_INCOMPLETE` 0 điểm, còn quyết định vẫn dựa trên các check khác.
- `checks.modes`: chế độ mặc định của từng check — `enforce` (tính điểm, mặc định), `monitor` (vẫn
  chạy và ghi finding nhưng không tính điểm, verdict có thêm `monitor_score`/`monitor_decision`) hoặc
  `off` (không chạy). Vd `{"via": "monitor", "duration": "off"}`. Đổi lúc đang chạy trên trang
  "Features & rules" (quyền operator), không cần restart. Lựa chọn đó được lưu vào PostgreSQL nếu
  có, nếu không thì vào `check-modes.json` cạnh file cấu hình (đổi bằng `checks.modes_file`), và
  được ưu tiên hơn giá trị trong `checks.modes`.
- `via.max_hops`: số hop Via tối đa trước khi báo `VIA_TOO_MANY_HOPS` (1–20).
- `default_country_code`: mã quốc gia để chuẩn hoá số, nên `0987654321`, `84987654321` và
  `+84 987 654 321` được coi là một số. Số máy lẻ (vd `1099`) giữ nguyên.
- `blacklist.file`: chỉ dùng khi **không** bật PostgreSQL (xem mục bên dưới); tương đối, map vào `/opt/call-telemetry/config/blacklist.json` — tự tạo khi
  bạn gọi API hậu kiểm bên dưới, không cần tạo tay.
- `redis_address`/`dashboard_url`: giữ nguyên nếu Redis và dashboard-api chạy cùng server (mặc định).
- `additional_report_urls`: mảng URL phụ, dùng khi muốn 1 bên thứ 3 (vd ScamGuard) cũng nhận được
  dữ liệu mỗi cuộc gọi song song với dashboard, không cần dashboard-api forward lại. Để trống `[]`
  nếu không dùng. Mỗi URL gửi độc lập — 1 URL chết/chậm không ảnh hưởng tới URL khác hay tới chính
  dashboard chính. **Khác với `dashboard_url`**: các URL này nhận bản **rút gọn** — chỉ
  `call_id`/`trunk`/`checked_at`/`duration_seconds`/`analysis`, **không có** `raw`/`normalized` (xem
  [TELEMETRY_SCHEMA.md](TELEMETRY_SCHEMA.md)) — vì bên ngoài thường chỉ cần kết quả check, không cần
  header SIP gốc.

Thêm số/IP vào blacklist (hậu kiểm, sau khi xác nhận gian lận thủ công):
```sh
curl -X POST http://127.0.0.1:9070/v1/blacklist/numbers \
  -H 'Content-Type: application/json' -d '{"number":"0987xxxxxx","reason":"confirmed fraud"}'
curl -X POST http://127.0.0.1:9070/v1/blacklist/networks \
  -H 'Content-Type: application/json' -d '{"network":"203.0.113.0/24","reason":"confirmed fraud"}'
```

Gỡ một mục khỏi blacklist, hoặc thêm allowlist (dải IP nhà mạng, số của công ty; chỉ bỏ qua bước
check blacklist, các check khác vẫn chạy):
```sh
curl -X DELETE 'http://127.0.0.1:9070/v1/blacklist?number=0987xxxxxx'
curl -X POST http://127.0.0.1:9070/v1/allowlist \
  -H 'Content-Type: application/json' -d '{"network":"198.51.100.0/24","reason":"SBC nhà mạng"}'
```
Các thao tác này cũng có trên dashboard.

**PostgreSQL: đăng nhập, lịch sử cuộc gọi và blacklist bên thứ ba (khuyên dùng):**
```sh
sudo apt-get install -y postgresql
cd /tmp/call-telemetry-package && sudo ./setup-database.sh
```
Script tạo tài khoản `admin`; mật khẩu nằm trong `/etc/call-telemetry/initial-admin-password` (chỉ
root đọc được). Đăng nhập, đổi mật khẩu ở trang **Account** rồi xoá file đó. Quyền: `viewer` chỉ xem,
`operator` sửa danh sách/rule, `admin` quản lý tài khoản. Lịch sử cuộc gọi tự xoá sau 90 ngày.

Sau đó vào **Features & rules** trên dashboard: Download → xem trước → Import. Nếu tải lỗi
`certificate signed by unknown authority` (mạng công ty ký lại HTTPS), xem cách xử lý trong
[DEPLOY.md](DEPLOY.md). Dashboard chưa có TLS và API cổng 9070 của backend không có đăng nhập, nên cả hai
chỉ nên nghe ở `127.0.0.1`.

Sửa file cấu hình xong thì:
```sh
sudo systemctl restart call-telemetry-backend
```

## 5. Config của `call-telemetry-agi` (bridge gọi từ dialplan)

File: `/etc/call-telemetry/agi-bridge.json`:

```json
{
  "backend_url": "http://127.0.0.1:9070",
  "trunk": "<tên trunk thật, chỉ là nhãn hiển thị trên dashboard>",
  "transport": "udp",
  "verstat_header": "X-VerStat"
}
```

- `verstat_header`: đổi nếu SBC/trunk thật của bạn gửi STIR/SHAKEN verstat bằng tên header khác.
- File này được đọc lại **mỗi lần** Asterisk gọi AGI (subprocess ngắn hạn) — sửa xong không cần
  restart gì.
- Trước khi dùng thật: xác nhận `CHANNEL(pjsip,remote_addr)` và `PJSIP_HEADER(read,User-Agent)`
  trả về giá trị đúng trên bản Asterisk của bạn (`asterisk -rvvv`, gọi thử, quan sát console).

## 6. Config của dashboard (UI)

Không có file config riêng — set qua flag trong
`/etc/systemd/system/call-telemetry-dashboard.service`:

```
ExecStart=/opt/call-telemetry/bin/dashboard-api -demo -static /opt/call-telemetry/dashboard -telemetry-backend-url http://127.0.0.1:9070
```

Mặc định bind `127.0.0.1:8090` — chủ đích không public ra mạng. Xem từ máy bạn qua SSH tunnel:

```sh
ssh -L 8090:127.0.0.1:8090 <user>@<server>
```
rồi mở `http://127.0.0.1:8090/telemetry`. Nếu cổng 8090 trên máy bạn đã bận, đổi số đầu, ví dụ
`ssh -L 18090:127.0.0.1:8090 ...` rồi mở `http://127.0.0.1:18090`.

Muốn mở thẳng trong mạng nội bộ (vd `http://192.168.56.10:8090`), thêm `DASHBOARD_BIND` và
`DASHBOARD_ALLOW_HOST` vào `/etc/call-telemetry/dashboard.env`, đổi `dashboard_url` của backend sang
địa chỉ đó và mở firewall chỉ cho mạng nội bộ: các lệnh nằm ở mục "Viewing the dashboard" trong
[DEPLOY.md](DEPLOY.md). Hai file này giữ nguyên khi cài lại gói. Mật khẩu đi qua mạng không mã hoá,
nên chỉ dùng trên mạng tin cậy.

## 7. Kiểm tra sau khi deploy

```sh
sudo systemctl status asterisk redis-server call-telemetry-backend call-telemetry-dashboard --no-pager
curl -s http://127.0.0.1:9070/healthz                       # {"status":"ok"}
sudo asterisk -rx "dialplan show <context-của-bạn>"          # thấy 2 dòng AGI
journalctl -u call-telemetry-backend -f                      # theo dõi lúc có cuộc gọi thật
```

Gọi thử 1 cuộc qua trunk thật, rồi xem trang **Telemetry** trên dashboard. Nếu chưa bật đăng nhập, có
thể kiểm tra bằng:
```sh
curl -s "http://127.0.0.1:8090/api/dashboard/telemetry?limit=5"
```
phải thấy bản ghi mới với `caller`, `called`, `analytics.alert_lvl`, `analytics.details`.

## Update sau khi sửa code

```sh
# dev machine
GOOS=linux GOARCH=amd64 bash examples/asterisk-demo/package.sh
scp -r dist/call-telemetry-package <user>@<server>:/tmp/call-telemetry-package

# server
cd /tmp/call-telemetry-package && sudo ./install.sh   # tự dừng service cũ, không bị "Text file busy"
```

Dialplan (`extensions.conf`) và `agi-bridge.json`/`backend.config.json` **không bị ghi đè** bởi
`install.sh` lần sau — chỉ binary/systemd unit được cập nhật.

## Troubleshooting

| Triệu chứng | Nguyên nhân thường gặp |
|---|---|
| `asterisk -rvvv` báo "Unable to connect to remote asterisk" | Service `asterisk` chưa chạy — `sudo systemctl status asterisk`, xem log `journalctl -u asterisk` |
| `pjsip show endpoints` báo "Unavailable" | Bình thường nếu endpoint không có registered contact (vd nhận inbound không đăng ký, match theo IP) — không chặn cuộc gọi vào |
| `cp: Text file busy` khi chạy lại `install.sh` | Đã fix trong `install.sh` hiện tại (tự `systemctl stop` trước khi copy binary) — nếu vẫn gặp, dừng tay 2 service rồi chạy lại |
| Backend không nhận được event | Kiểm tra `agi-bridge.json`'s `backend_url` đúng `listen_address` của backend; `journalctl -u call-telemetry-backend` xem lỗi parse/validate |
| Log backend báo `dashboard ingest rejected` với status 401 | `DASHBOARD_INGEST_TOKEN` trong `/etc/call-telemetry/backend.env` và `dashboard.env` phải giống nhau; sửa xong restart cả 2 service |
| Dashboard không có dữ liệu dù backend nhận event | Kiểm tra `dashboard_url` trong `backend.config.json` trỏ đúng `dashboard-api`; `curl http://127.0.0.1:8090/api/dashboard/telemetry` trực tiếp để loại trừ |

## Đã test thật trên VM

Luồng này đã chạy thật (không phải chỉ lý thuyết) trên 1 VM VMware riêng:
Ubuntu + Asterisk `20.6.0~dfsg+~cs6.13.40431414-2build5` (gói `asterisk` từ apt) + Redis + SIPp
(gói `sip-tester`). Dùng chính `asterisk/pjsip.conf` + `asterisk/extensions.conf` của demo (vì VM
đó không có trunk thật nào cần giữ), build gói trên Windows với
`GOOS=linux GOARCH=amd64 bash package.sh`, deploy qua `scp` + `install.sh`, gọi test bằng
`sipp -sf invite.xml -inf clean.csv -i 127.0.0.1 -p 6001 127.0.0.1:5060 -m 1`, và xác nhận
`GET /api/dashboard/telemetry` trả về đúng 2 bản ghi (start + end) với `alert_lvl: "low"`,
`checks` đều `"clear"`, `verstat: "passed"`.
