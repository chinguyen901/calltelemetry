.\scripts\test.ps1              # unit: gofmt, go vet, test không cần DB, đo coverage (~30 giây)
.\scripts\test.ps1 integration  # toàn bộ test, có PostgreSQL + Redis thật (~1-2 phút)
.\scripts\test.ps1 e2e          # build dashboard + Playwright (~1 phút)
.\scripts\test.ps1 all          # cả 3 bước trên


Trên Linux hoặc CI thì dùng bash scripts/test.sh [unit|integration|e2e|all].

Bước integration tự bật PostgreSQL và Redis tạm thời trong Docker của WSL, chạy xong thì xóa sạch. Bước này chỉ chạy image có sẵn, không build Docker image cho dự án.
Không cho skip: nếu còn test nào bị skip vì thiếu database thì cả lượt chạy bị tính là fail, để không bao giờ "pass" nhầm.
Mục đích từng test (khoảng 100 test, xếp theo khu vực) nằm trong docs/testing.md, mỗi test một dòng.