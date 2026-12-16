# Hướng dẫn chạy test

Toàn bộ test của dự án chia làm 4 tầng. Mỗi tầng chạy bằng một lệnh.

| Tầng | Lệnh (Windows) | Lệnh (Linux/WSL/CI) | Cần gì | Thời gian |
| --- | --- | --- | --- | --- |
| Unit | `.\scripts\test.ps1` | `bash scripts/test.sh` | Go 1.27.4 | ~30 giây |
| Integration | `.\scripts\test.ps1 integration` | `bash scripts/test.sh integration` | Docker + Compose (trên Windows: Docker trong WSL) | ~1–2 phút |
| E2E dashboard | `.\scripts\test.ps1 e2e` | `bash scripts/test.sh e2e` | Go, Node.js 22, pnpm | ~1 phút |
| **Tất cả** | `.\scripts\test.ps1 all` | `bash scripts/test.sh all` | Cả ba thứ trên | ~3–4 phút |
| Hiệu năng | — | `bash scripts/perf.sh` | Docker + Compose | ~1,5 phút |

## Mỗi tầng làm gì

**Unit:**
- `gofmt` (code đúng format) và `go vet`.
- `go test ./...` kèm đo coverage (`.cache/coverage.out`).
- Các test cần PostgreSQL hoặc Redis sẽ tự **skip** ở tầng này.

**Integration:**
- Bật PostgreSQL 16 và Redis 7.4 tạm thời bằng [compose.test.yaml](../compose.test.yaml) (chạy trên tmpfs, xóa sạch sau khi chạy). Đây chỉ là chạy image có sẵn, không build Docker image cho dự án.
- Chạy lại **toàn bộ** `go test ./...` bên trong container `golang:1.27.4-bookworm`, cùng network với 2 dịch vụ trên, có bật `-race` để bắt lỗi tranh chấp dữ liệu giữa các goroutine.
- Script báo **thất bại nếu còn bất kỳ test nào bị skip**, để không thể "pass" nhầm vì thiếu database.
- Log đầy đủ nằm ở `.cache/test-integration.log`.
- Trên Windows, `test.ps1` gọi `scripts/test.sh` trong WSL (distro `Ubuntu`, đổi được bằng `$env:WSL_DISTRO`). Lý do: Windows và cả WSL không kết nối được vào cổng mà Docker publish ra loopback, nên test phải chạy trong container.

**E2E:**
- `pnpm build` dashboard.
- Playwright mở Chromium và chạy 2 project:
  - `demo`: `dashboard-api -demo -static dist` (port 18090), 4 kịch bản.
  - `telemetry`: một `dashboard-api` thứ hai (port 18091) ghép với `call-telemetry-backend` thật
    (port 19070). Backend chạy không Redis, không PostgreSQL, file lưu trong một thư mục tạm mới mỗi
    lần chạy ([e2e/start-telemetry-backend.mjs](../dashboard/e2e/start-telemetry-backend.mjs)). Có 2
    kịch bản (từ F3: 3).

**Hiệu năng:**
- k6 bắn 100 cuộc gọi/giây trong 1 phút vào backend thật (chạy trong container, dùng Redis thật).
- Đổi tải bằng `RATE=300 DURATION=2m bash scripts/perf.sh`.
- Ghi kết quả vào [docs/perf/](perf/README.md).

Chạy một test lẻ: `go test ./internal/evaluation/ -run TestRunnerTimesOutSlowRequiredCheck -v`.

Chạy test tích hợp bằng database của mình thay vì compose: đặt các biến dưới đây. Mỗi URL phải trỏ tới một database **rỗng, dùng xong bỏ**, và cho phép đăng nhập không mật khẩu (`trust`), vì test tự tạo role rồi đăng nhập bằng role đó.
- `CALLTELEMETRY_ADMIN_TEST_DATABASE_URL`
- `CALLTELEMETRY_SCREENING_TEST_DATABASE_URL`
- `CALLTELEMETRY_CONSOLE_TEST_DATABASE_URL`
- `CALLTELEMETRY_TEST_REDIS_URL`

## Kết quả lần chạy đầy đủ gần nhất (2026-12-15, F3)

| Tầng | Kết quả |
| --- | --- |
| Unit | 27 package pass; coverage toàn dự án 50,4% (tính cả `cmd/*` chưa có test) |
| Integration (`-race`) | 27 package pass, **239 test và subtest pass, 0 skip** |
| E2E | 7/7 pass trên Chromium (4 demo + 3 telemetry) |
| Hiệu năng | p95 `POST /v1/events/start` = 0,99 ms ở 100 cuộc gọi/giây, 0% lỗi ([chi tiết](perf/2026-12-15-f3-call-rate-rules.md)) |

## Mục đích từng test

Cột **Loại**: U = unit (không cần dịch vụ ngoài), I = cần PostgreSQL/Redis (chỉ chạy ở tầng integration).

### Đường đánh giá cuộc gọi của SBC

| Test | Loại | Kiểm tra gì |
| --- | --- | --- |
| **internal/evaluation** — mô hình dữ liệu, runner, chấm điểm | | |
| `TestRequestValidate` | U | 16 kiểu request SBC gửi sai (ID rỗng, IP có zone, port 0, transport lạ, số không phải E.164, domain sai, quá 8 domain, identity mâu thuẫn, gửi cả hai nguồn identity…) đều bị từ chối trước khi tới detector. |
| `TestDiagnosticRequestMayOmitSIP` | U | Request chẩn đoán (không phải admission) được phép không có SIP. |
| `TestSHAKENObservationLimits` | U | Bằng chứng SHAKEN thô: chặn ký tự điều khiển, số không E.164, quá nhiều header. |
| `TestNumberAndDomainNormalization` | U | Chuẩn E.164 và chuẩn hóa domain (chữ thường, bỏ dấu chấm cuối, chặn nhãn bắt đầu bằng `-`). |
| `TestTransactionKey` | U | Khóa giao dịch ổn định khi gửi lại cùng INVITE, nhưng khác nhau giữa các trunk. Nhờ vậy velocity không đếm trùng một cuộc gọi và không trộn dữ liệu giữa các trunk. |
| `TestRunnerSelectsChecksFromPolicy` | U | Admission luôn chạy peer + reputation; velocity/identity chỉ chạy khi policy của trunk bật. |
| `TestRunnerTimesOutSlowRequiredCheck` | U | Detector chậm bị cắt theo timeout riêng, quyết định không bị trễ. Check bắt buộc bị timeout → `verify` và không có điểm. |
| `TestRunnerRecoversFromDetectorPanic` | U | Detector panic không làm sập API; kết quả `CHECK_FAILED`. |
| `TestRunnerSaturationAndMissingDetector` | U | Hết slot đồng thời → `CHECK_SATURATED` ngay; detector chưa cấu hình → `CHECK_UNAVAILABLE`. |
| `TestResponseScoring` | U | Điểm cộng giữa các nhóm, trong một nhóm chỉ lấy finding mạnh nhất, tối đa 100, so với ngưỡng `verify_at`; request chẩn đoán không có quyết định. |
| `TestPolicyAuthorizes` | U | Peer IPv6 phải khớp cả network lẫn transport. |
| `TestCallRulesMatchEnabledPatternsAndPreferVerification` | U | Rule số/domain trên dashboard: wildcard, khớp chính xác, bỏ rule tắt, ưu tiên rule `verify`. |
| `TestCallRuleVerificationPreservesPeerRejectionAndScoreGrouping` | U | Rule `verify` không ghi đè việc từ chối peer lạ; điểm vẫn gom theo nhóm. |
| **internal/detectors** — từng detector | | |
| `TestDetectorAuthorizesOnlyConfiguredPeerAndTransport` | U | Peer authorization: chỉ IP/transport đã khai báo mới qua; IPv4-mapped IPv6 được quy về IPv4; peer lạ +70 điểm. |
| `TestReputationWithoutIntelligenceIsUnavailable` | U | Chưa có dữ liệu threat intel thì báo `unavailable`, không âm thầm cho qua. |
| `TestReputationMatchesNetworkNumberAndDomain` | U | Khớp IP theo mọi prefix bao ngoài, số và domain; số bị xác nhận lừa đảo được ưu tiên hơn số chỉ đáng ngờ. |
| `TestReputationIgnoresWeakAndExpiredIndicators` | U | Bỏ qua indicator có độ tin cậy < 70 hoặc đã hết hạn; báo thiếu số gọi. |
| `TestReputationAppliesCallRules` | U | Rule dashboard thành finding có nguồn `call_rule:id:revision`, rule `verify` yêu cầu xác minh. |
| `TestIdentityPolicyOnUpstreamEvidence` | U | 6 trường hợp kết quả STIR/SHAKEN từ SBC: thiếu (tùy chọn/bắt buộc), verifier lỗi, xác minh hỏng, số đã xác minh khác số khai báo, khớp. |
| `TestVelocitySkipsWithoutPolicyPeerOrStore` | U | Velocity không chạm Redis khi tắt, khi peer chưa được phép (tránh đếm traffic giả), hoặc khi không có Redis. |
| `TestVelocityCountsAgainstRedis` | I | Đếm theo Redis thật: gửi lại cùng giao dịch không bị đếm 2 lần; vượt giới hạn 10 giây → `CLAIMED_CALLER_RATE_HIGH`. |
| **internal/sipparser** — đọc INVITE thô | | |
| `TestParseInviteExtractsTransactionAndClaims` | U | Lấy Call-ID, CSeq, branch, tag, số gọi/bị gọi, domain từ INVITE hợp lệ. |
| `TestParseInviteHonorsPrivacy` | U | `Privacy: id` → không chuyển số và domain của người gọi đi. |
| `TestParseInviteRejectsBadMessages` | U | Từ chối 8 kiểu message hỏng: xuống dòng LF, không phải INVITE, re-INVITE, thiếu tag, Call-ID trùng, body sai độ dài, quá 64 KiB, ký tự điều khiển. |
| `TestStandardParserCustomSources` | U | Cấu hình trunk chọn nguồn số (vd ưu tiên P-Asserted-Identity); tel URI có dấu phân cách được làm sạch. |
| `TestNewStandardRejectsBadOptions` | U | Cấu hình parser sai (trường lạ, header sai, > 8 nguồn, 2 object JSON) bị từ chối. |
| `TestParseInviteCollectsSHAKENEvidence` | U | Có header Identity → gom chữ ký + số để evaluator tự xác minh SHAKEN. |
| **internal/evaluationapi, internal/mtls** — xác thực SBC | | |
| `TestLoadAccess` | U | File quyền SBC: hợp lệ thì tìm đúng tenant; 8 kiểu lỗi (rỗng, trường lạ, thiếu trunk, operation nội bộ, fingerprint sai, chứng chỉ trùng, 2 tài liệu JSON, > 1 MiB) đều làm dịch vụ không khởi động. |
| `TestReadinessAndUnauthenticatedEvaluation` | U | `/readyz` chỉ sẵn sàng khi đã có policy; gọi không có chứng chỉ client → 403. |
| `TestCapturedIdentityGrantAndAdmissionAudit` | U | SBC chỉ gửi được bằng chứng SHAKEN khi được cấp quyền, và quyết định admission được ghi audit. |
| `TestServerAndClientConfig` | U | Server bắt buộc chứng chỉ client đã xác minh, tối thiểu TLS 1.2; client gắn CA riêng. |
| `TestConfigRejectsMissingOrEmptyFiles` | U | Thiếu file key/CA hoặc CA không phải PEM → lỗi. |
| `TestParseFingerprint` | U | Fingerprint dạng hex thường hoặc có dấu `:`; chặn độ dài/ký tự sai. |
| `TestPeerFingerprint` | U | Chỉ chứng chỉ trong chuỗi **đã xác minh** mới định danh được peer. |
| **internal/shaken** | | |
| `TestRegistryAndCallVerification` | U | Xác minh STIR/SHAKEN đầy đủ: trust list, CRL, cache chứng chỉ theo tenant, lỗi tải chứng chỉ không bị coi là lừa đảo, chặn chữ ký cũ và dữ liệu tin cậy hết hạn. |
| **internal/parserapi** — nhận SIP qua HTTPS/HEP3 | | |
| `TestDecodeHEP` / `TestDecodeHEPRejectsInvalidFrames` | U | Giải mã gói HEP3 và từ chối gói hỏng. |
| `TestHEPSourceAuthentication` | U | Nguồn HEP phải khớp capture ID, IP và khóa xác thực. |
| `TestHEPForwardsSHAKENObservation` | U | Cuộc gọi bắt qua HEP chuyển đúng bằng chứng SHAKEN sang evaluator. |
| **internal/adminapi** — API cấu hình | | |
| `TestTrunkValidation` | U | 9 kiểu cấu hình trunk sai (ngưỡng ngoài 1–100, bật "bắt buộc" mà tắt feature, giới hạn 0, CIDR có host bit, transport lạ, peer trùng…); peer được sắp xếp. |
| `TestIndicatorValidation` | U | Indicator IP/số/domain hợp lệ và 5 kiểu sai (vd `confirmed_fraud` cho domain). |
| `TestBundleMergeAndReplaceRules` | U | Import merge ghi đè đúng khóa; import replace bắt buộc có đủ mảng để không xóa nhầm policy; chặn schema lạ và trunk trùng. |
| `TestAdminHandlerAccessAndOptimisticLocking` | U | Phân quyền đọc/ghi theo chứng chỉ, bắt buộc `If-Match`, từ chối ghi bằng ETag cũ (chống 2 người sửa đè nhau). |
| `TestAdminHandlerRejectsBadWrites` | U | Trunk ID lệch route, trường JSON lạ, trunk không tồn tại, patch rỗng, mode import lạ, content-type không phải JSON. |
| `TestLoadAdminAccess` | U | File quyền admin hợp lệ/không hợp lệ. |
| **internal/postgres** | | |
| `TestAdminConfiguration` | I | Migration + quyền DB thật: import/export theo tenant, ghi đồng thời, version policy tăng, evaluator đọc được cấu hình mới, mọi thay đổi vào audit. |

### Backend Asterisk (call-telemetry-backend)

| Test | Loại | Kiểm tra gì |
| --- | --- | --- |
| `TestStartChecksTimeOutWithoutDelayingDecision` | U | F1: Redis giả nhận kết nối mà không trả lời. 2 check Redis bị cắt ở timeout riêng (40 ms), các check khác vẫn chạy, có `CHECK_INCOMPLETE` 0 điểm, quyết định vẫn ra (`warning` từ blacklist) trong ~50 ms. Dùng đúng cấu hình Redis client của production. |
| `TestStartChecksPerCheckTimeoutOverride` | U | `timeouts_ms` cho một check dài hơn mức mặc định được áp dụng. |
| `TestStartChecksReportEveryCheck` | U | Cả 8 check đều có trạng thái trong `checks`. |
| `TestViaCheckInEngine` | U | Check Via trong engine: không có Via, hop mới nhất là IP public khác, hop cũ trong blacklist, hop sai cú pháp. |
| `TestRunKeepsCheckOrder` / `TestRunIsConcurrent` | U | Runner: kết quả theo đúng thứ tự check; 3 check 50 ms xong trong ~50 ms (thật sự song song). |
| `TestRunPerCheckTimeout` | U | Check vượt timeout riêng bị ghi `timeout` (kể cả khi nó tự trả kết quả sau khi bị huỷ), không giữ các check khác. |
| `TestRunBudgetAbandonsUncooperativeCheck` | U | Check bỏ qua context bị bỏ lại khi hết ngân sách chung; quyết định không trễ hơn ngân sách. |
| `TestRunRecoversPanic` | U | Check panic → `failed`, không sập backend. |
| `TestParse` / `TestSplitSeparatesCommaJoinedHops` / `TestHopAddress` | U | Đọc một hop Via (transport, host, port, branch, received, IPv6 trong ngoặc vuông); tách nhiều hop trên một dòng. |
| `TestAnalyze` | U | 11 trường hợp check Via, gồm cả dạng Asterisk chuyển sang (PJSIP gắn `received=` vào hop mới nhất, nên chỉ so sent-by), NAT, hostname, quá số hop. |
| `TestCheckModeOffSkipsTheCheck` | U | F2: check `off` không chạy. Số trong blacklist không bị tra cứu; 2 check Redis tắt thì quyết định ra ngay dù Redis giả đang treo (timeout 5 giây), tức là không hề gọi Redis. Tắt cả 8 check vẫn ra `allow`. |
| `TestCheckModeMonitorRecordsWithoutScoring` | U | F2: check `monitor` vẫn ghi finding (gắn `mode: monitor`) nhưng 0 điểm, `allow`; verdict và `analysis` có `monitor_score` 100 / `monitor_decision` `warning`. Đổi về `enforce` có tác dụng ngay ở cuộc gọi sau, và finding enforce giữ nguyên dạng JSON cũ. |
| `TestCheckModeDuration` | U | F2: check `duration` lúc kết thúc cuộc gọi theo đủ 3 chế độ; `checks.duration` là `match`/`clear`/`off`. |
| `TestCheckModeAPI` | U | F2: `GET /v1/check-modes` liệt kê đủ 9 check; `PUT` trả 200/400/404/415 đúng trường hợp; lưu lỗi trả 503 và không đổi chế độ. |
| `TestRegistryDefaultsAndOverrides` / `TestRegistryKeepsModeWhenSaveFails` | U | Package `modes`: mặc định từ cấu hình, check lạ coi là `enforce`, registry nil enforce hết; lưu lỗi thì không áp dụng. |
| `TestFileStoreSurvivesRestart` / `modes.TestParse` | U | Lựa chọn lưu trong file thắng giá trị mặc định sau restart; bỏ qua check đã bị xoá hoặc giá trị lạ; file hỏng thì không khởi động. |
| `TestWriteReplacesAtomically` | U | Package `jsonfile`: 50 lần ghi đè liên tiếp đều trọn vẹn, không để lại file tạm. |
| `TestLoadConfigCheckModes` | U | `checks.modes` đọc đúng; `check-modes.json` mặc định nằm cạnh file cấu hình; từ chối tên check hoặc chế độ lạ. |
| `TestDefaultRateRulesKeepTheOldChecks` | U | F3: không khai báo rule thì 3 rule mặc định cho đúng mã, điểm và `detail` như các check cũ (cuộc gọi thứ 11 từ một số → `CALLER_RATE_HIGH` 20 điểm; số thứ 4 từ một thiết bị → `INSTANCE_MULTIPLE_CALLERS` 25 điểm), giờ với bộ đếm in-memory. |
| `TestCustomRateRules` | U | F3: rule của operator có hiệu lực ngay; `0281234567` và `+84281234567` được đếm là một số; rule monitor không tính điểm; danh sách đã lưu thay hẳn rule mặc định; cuộc gọi không có trường nào để đếm → `not_applicable`. |
| `TestRateRuleAPI` | U | F3: `GET/PUT/DELETE /v1/rate-rules`; rule sai, mã trùng với check khác, thiếu `rules`, trường lạ → 400; lưu lỗi → 503 và không đổi gì. |
| `TestLoadConfigRateRules` | U | F3: cấu hình cũ sinh 3 rule; `rate_rules` thay thế; không được dùng cả hai; chọn bộ đếm theo `redis_address`; `checks.modes.device_instance` báo lỗi chỉ sang rule `INSTANCE_MULTIPLE_CALLERS`. |
| `TestValidate` / `TestLegacyRules` | U | Package `ratelimit`: 12 kiểu rule sai bị từ chối; 3 rule mặc định giữ mã, điểm, ngưỡng cũ. |
| `TestMemoryCounterSlidingWindow` / `TestMemoryCounterBounded` | U | Bộ đếm in-memory: cùng Call-ID tính một lần, cửa sổ trượt đúng biên (giống Redis); dọn cửa sổ hết hạn; đầy thì báo lỗi thay vì xoá số đếm còn hiệu lực. |
| `TestEvaluate` | U | 2 rule đếm cùng một thứ dùng chung bộ đếm; rule `off` và rule thiếu trường không đếm; đếm giá trị khác nhau; Redis không có client thì báo lỗi, không trả 0. |
| `TestRuleSetAndFileStore` | U | Lưu file rồi khởi động lại vẫn còn; danh sách rỗng đã lưu không quay về mặc định; reset xoá file; file không hợp lệ chặn khởi động. |
| `TestRedisCounterMatchesMemoryCounter` | I | Redis thật và bộ đếm memory cho cùng kết quả với 2 key có 2 cửa sổ khác nhau, trong một lần gọi. |
| `TestLoadConfigChecksAndVia` | U | Mặc định của `checks`/`via`; từ chối ngân sách > 1500 ms hoặc < 10 ms, timeout lớn hơn ngân sách, tên check lạ, `max_hops` ngoài 1–20. |
| `TestEngineHandleStartFlagsBlacklistedNumberAsWarning` | U | Số trong blacklist xác nhận → `warning`. |
| `TestEngineHandleStartClearCallIsAllow` | U | Cuộc gọi sạch → `allow`. |
| `TestEngineHandleStartFlagsSuspiciousUserAgent` | U | User-Agent của công cụ dò quét bị cộng điểm. |
| `TestEngineHandleEndAddsAbnormalDurationToScore` | U | Thời lượng bất thường cộng điểm lúc kết thúc cuộc gọi. |
| `TestEngineHandleStartFallsBackToVerstatInFromHeader` | U | Không có header X-VerStat thì đọc verstat trong From. |
| `TestEngineHandleEndWithoutPendingStartStillSucceeds` | U | Sự kiện kết thúc không có sự kiện bắt đầu tương ứng vẫn xử lý được. |
| `TestAddNetworkRejectsInvalidCIDR` | U | Không thêm được CIDR sai. |
| `TestFeedMatchScoresBelowConfirmedAndAllowlistWins` | U | Khớp nguồn bên thứ ba có điểm thấp hơn mục xác nhận; allowlist chỉ bỏ qua blacklist. |
| `TestListAPI` | U | API blacklist/allowlist; lưu trữ lỗi thì không đổi dữ liệu trong bộ nhớ. |
| `TestLoadConfigAppliesDefaultsAndResolvesRelativePaths` / `TestLoadConfigRejectsUnknownFields` | U | Giá trị mặc định, đường dẫn tương đối, chặn trường cấu hình lạ. |
| `TestDurationPolicyClassify` | U | Phân loại thời lượng quá ngắn/quá dài. |
| `TestUserAgentMatcher` | U | So khớp User-Agent đáng ngờ (mặc định + tự cấu hình). |
| `TestClassifyVerStat` | U | Phân loại verstat/attestation từ chuỗi header. |
| `TestDashboardClientSendsFullEventToDashboardAndTrimmedToReportURLs` / `TestDashboardClientSubmitIsNoOpWithNoURLs` | U | Gửi báo cáo bất đồng bộ: dashboard nhận đủ, đối tác nhận bản rút gọn; không có URL thì không làm gì. |
| `TestBlacklistConfirmedEntriesPersistAndReload` | U | Mục xác nhận được lưu và nạp lại sau khởi động. |
| `TestBlacklistImportMergesAndCollectsPerEntryErrors` | U | Import CSV gộp dữ liệu, báo lỗi từng dòng. |
| `TestBlacklistFeedNetworksDoNotPersistAndConfirmedWinsOverFeed` | U | Mạng từ feed không ghi vào file; mục xác nhận thắng feed. |
| `TestExpiredFeedStopsMatching` / `TestNormalizeNumber` | U | Feed hết hạn ngừng khớp; chuẩn hóa số theo mã quốc gia. |
| `TestFeedParsersRejectUnsafeNetworks` | U | Parser feed bỏ mạng nguy hiểm (vd `0.0.0.0/0`, mạng private). |
| `TestFeedPreviewHasNoEffectUntilImported` | U | Xem trước không đổi gì cho tới khi bấm import. |
| `TestFeedImportFailureKeepsPreviousList` | U | Import hỏng giữ nguyên danh sách cũ. |
| `TestFeedAutomaticRefresh` | U | Tự cập nhật theo lịch; từ chối bản mới mất quá nửa mục. |
| `TestScreeningStorage` | I | Lưu blacklist/feed trên PostgreSQL thật: import 130.000 mạng, import hỏng giữ bản cũ, tách tenant, xóa sạch. Từ F2: chế độ check theo tenant (migration 007), lưu đè được, database từ chối chế độ lạ. Từ F3: rule call rate (migration 008) — chưa lưu, lưu đè, danh sách rỗng, tách tenant, reset. |

### Cầu nối AGI (cmd/asterisk-agi)

| Test | Loại | Kiểm tra gì |
| --- | --- | --- |
| `TestParseAGIResult` | U | Đọc phản hồi `200 result=1 (giá trị)` của Asterisk, kể cả giá trị có ngoặc. |
| `TestParseSipInstance` | U | Lấy `+sip.instance` từ header Contact. |
| `TestLoadBridgeConfigDefaults` | U | Giá trị mặc định; thiếu `backend_url` thì lỗi. |
| `TestReportStartPostsEvent` | U | Giả lập Asterisk qua giao thức AGI: gửi đúng sự kiện bắt đầu (IP bỏ port, đủ các hop Via, số gọi). |
| `TestCallDurationFallsBack` | U | Thử lần lượt các hàm dialplan để lấy thời lượng. |
| `TestPostJSONReportsBackendErrors` | U | Backend trả lỗi thì báo lỗi. |

### Dashboard

| Test | Loại | Kiểm tra gì |
| --- | --- | --- |
| `TestHandlerAcceptsOnlyLocalOrAllowedHosts` | U | Chống DNS rebinding: chỉ nhận Host loopback hoặc host được cho phép. |
| `TestRolesLimitAccess` / `TestIngestNeedsItsToken` / `TestSessionsEnd` / `TestSignInLimitsFailures` / `TestChangesAreLoggedWithoutPasswords` | U | Phân quyền viewer/operator/admin (từ F2/F3: xem `check-modes`/`rate-rules` cần viewer, đổi cần operator), token nhận báo cáo, đăng xuất, giới hạn đăng nhập sai, nhật ký thay đổi không chứa mật khẩu. |
| `TestTelemetryStore*` (3 test) | U | Bộ đệm vòng cuộc gọi: từ chối dữ liệu thiếu, mới nhất trước, giới hạn số lượng. |
| `TestEnvOrAndSplitHosts` | U | Đọc biến môi trường `DASHBOARD_BIND` / `DASHBOARD_ALLOW_HOST`. |
| `TestStaticDashboard` | U | `/api/` đi vào API, file build có cache dài, route của SPA trả `index.html`, chặn `..`. |
| `TestConsoleStorage` | I | Tài khoản và lịch sử cuộc gọi trên PostgreSQL thật, chỉ dùng quyền mà migration cấp. |
| `e2e/smoke.spec.ts` (Playwright, 4 test) | E2E | Trang Overview kết nối API và có dữ liệu; mở được mọi trang từ sidebar; tìm kiếm Evaluations báo "không có kết quả"; mở thẳng URL `/telemetry` từ server. Test nào (cả 2 file) cũng fail nếu trang có lỗi JavaScript chưa bắt. |
| `e2e/telemetry.spec.ts` (Playwright, 3 test) | E2E | F3: operator thêm rule "Calls to one number" trên UI, cuộc gọi thứ 2 tới cùng số bị cộng 30 điểm, đổi rule sang monitor được lưu ở backend, "Use the configuration's rules" đưa về 3 rule. F2, với backend thật: panel "Check modes" có 8 check và đúng cột Default; thẻ check hiện Enforce/Mixed/Off; chọn `Off` trên UI được lưu ở backend. Số trong blacklist khi check đang monitor ra `allow`, 0 điểm, `monitor_decision: warning`, và cửa sổ chi tiết trên trang Telemetry hiện "With monitored checks enforced: warning". |

## Chưa có test

- Các `main.go` của `admin-api`, `evaluation-api`, `sip-parser`, `call-telemetry-backend` và `sipp-lab` chỉ ghép nối cấu hình. Chúng được kiểm bằng chạy thật trên VM, không có unit test.
- `internal/parserapi` (28,9%) và `internal/telemetrybackend/verstat` (37%) có coverage thấp. Nên bổ sung khi sửa hai package này.
