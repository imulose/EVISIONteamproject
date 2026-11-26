"""
sqli_demo.py - SQL Injection 로그인 우회 & Prepared Statement 방어 시연
OWASP Juice Shop 'Login Admin' 챌린지의 취약 코드(routes/login.ts)를 Python + SQLite로 재현.

  - 외부 사이트에 접속하지 않음. 메모리 DB(:memory:)만 사용하는 로컬 시연용.
  - 실행: python sqli_demo.py   (표준 라이브러리만 사용, 설치 필요 없음)
"""
import hashlib
import sqlite3


def h(pw: str) -> str:
    # Juice Shop의 security.hash()는 MD5를 사용 (실서비스에서는 bcrypt/argon2 권장)
    return hashlib.md5(pw.encode()).hexdigest()


def setup_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE Users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT, deletedAt TEXT)")
    db.executemany(
        "INSERT INTO Users (email, password, role, deletedAt) VALUES (?, ?, ?, NULL)",
        [
            ("admin@juice-sh.op", h("S3cr3t-Adm1n-P@ss"), "admin"),   # 공격자는 이 비밀번호를 모름
            ("jim@juice-sh.op", h("ncc-1701"), "customer"),
        ],
    )
    return db


# ---------------------------------------------------------------------------
# [취약] Juice Shop 원본과 같은 방식: 입력값을 SQL 문자열에 직접 이어 붙임
#   models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}' AND password = '${...}' ...`)
# ---------------------------------------------------------------------------
def login_vulnerable(db, email, password):
    query = (
        f"SELECT * FROM Users WHERE email = '{email}' "
        f"AND password = '{h(password)}' AND deletedAt IS NULL"
    )
    print(f"    실행된 SQL  : {query}")
    try:
        return db.execute(query).fetchone()
    except sqlite3.Error as e:
        print(f"    SQL 오류    : {e}")   # 오류 메시지 노출 자체도 공격 단서가 됨
        return None


# ---------------------------------------------------------------------------
# [안전] Fix 2와 같은 방식: 쿼리 구조를 고정하고 값은 바인딩(Prepared Statement)
#   models.sequelize.query('SELECT * FROM Users WHERE email = $1 AND password = $2 ...',
#                          { bind: [req.body.email, security.hash(req.body.password)] })
# ---------------------------------------------------------------------------
def login_secure(db, email, password):
    query = "SELECT * FROM Users WHERE email = ? AND password = ? AND deletedAt IS NULL"
    print(f"    실행된 SQL  : {query}")
    print(f"    바인딩 값   : {[email, h(password)]}")
    return db.execute(query, (email, h(password))).fetchone()


def show(result):
    if result:
        print(f"    결과        : ✅ 로그인 성공 → {result[1]} (role={result[3]})")
    else:
        print("    결과        : ❌ 로그인 실패 (401 Invalid email or password.)")


def main():
    db = setup_db()
    cases = [
        ("정상 사용자 로그인", "jim@juice-sh.op", "ncc-1701"),
        ("틀린 비밀번호", "admin@juice-sh.op", "1234"),
        ("SQLi 페이로드 (Login Admin)", "' OR 1=1--", "아무거나"),
        ("SQLi 페이로드 (특정 계정 지정)", "admin@juice-sh.op'--", "아무거나"),
    ]
    for title, fn in (("[1] 취약한 로그인 (문자열 결합)", login_vulnerable),
                      ("[2] 안전한 로그인 (Prepared Statement)", login_secure)):
        print("=" * 78)
        print(title)
        print("=" * 78)
        for name, email, pw in cases:
            print(f"\n  ▶ {name}\n    입력 email  : {email}")
            show(fn(db, email, pw))
        print()

    print("=" * 78)
    print("정리")
    print("  - 취약 버전: ' 가 문자열을 닫고 -- 가 뒤의 비밀번호 조건을 주석 처리 → 첫 번째 사용자(admin)로 로그인")
    print("  - 안전 버전: 같은 입력이 '이메일 문자열 값' 그 자체로 비교됨 → 해당 이메일이 없으므로 실패")
    print("  - 핵심: 입력값이 SQL '구문'이 아니라 '데이터'로만 취급되도록 쿼리와 값을 분리")


if __name__ == "__main__":
    main()
