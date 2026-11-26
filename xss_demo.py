"""
xss_demo.py - XSS 실행 & Output Encoding / CSP 방어 시연
OWASP Juice Shop 'DOM XSS' 챌린지(검색창 → bypassSecurityTrustHtml → innerHTML)를 재현.

  - 내 PC(127.0.0.1)에서만 열리는 로컬 서버. 표준 라이브러리만 사용, 설치 필요 없음.
  - 실행: python xss_demo.py  → 브라우저에서 http://127.0.0.1:8000 접속
  - 종료: Ctrl + C

페이지 구성
  /dom-vuln      DOM XSS 취약   : URL #q= 값을 innerHTML로 삽입 (Juice Shop 검색과 같은 구조)
  /dom-safe      DOM XSS 방어   : textContent 사용 + CSP 헤더
  /reflect-vuln  Reflected 취약 : 서버가 ?q= 값을 HTML에 그대로 출력
  /reflect-safe  Reflected 방어 : 서버가 html.escape()로 Output Encoding 후 출력
"""
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 8000
PAYLOAD_IFRAME = '<iframe src="javascript:alert(`xss`)">'
PAYLOAD_SCRIPT = '<script>alert("XSS Test")</script>'
PAYLOAD_IMG = '<img src=x onerror=alert("reflected")>'

CSP = "default-src 'self'; script-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'"

STYLE = """<style>
body{font-family:system-ui,'Malgun Gothic',sans-serif;max-width:820px;margin:32px auto;padding:0 16px;line-height:1.6}
code{background:#f2f2f2;padding:2px 5px;border-radius:4px}
.box{border:1px solid #ccc;border-radius:8px;padding:12px 16px;margin:12px 0}
.bad{border-color:#d33}.good{border-color:#2a2}
a{word-break:break-all}
</style>"""


def page(title, body):
    return f"<!doctype html><html lang='ko'><head><meta charset='utf-8'><title>{title}</title>{STYLE}</head><body>{body}</body></html>"


def q(s):  # URL에 넣기 위한 간단 인코딩
    from urllib.parse import quote
    return quote(s, safe="")


INDEX = page("XSS Demo", f"""
<h1>XSS 방어 시연 (로컬 전용)</h1>
<h2>1. DOM XSS (Juice Shop DOM XSS 챌린지 재현)</h2>
<div class='box bad'><b>취약</b> innerHTML 삽입<br>
 <a href='/dom-vuln#q={q(PAYLOAD_SCRIPT)}'>① &lt;script&gt; 페이로드</a> → 삽입되지만 실행 안 됨<br>
 <a href='/dom-vuln#q={q(PAYLOAD_IFRAME)}'>② &lt;iframe src=javascript:&gt; 페이로드</a> → 실행됨</div>
<div class='box good'><b>방어</b> textContent + CSP<br>
 <a href='/dom-safe#q={q(PAYLOAD_IFRAME)}'>③ 같은 &lt;iframe&gt; 페이로드</a> → 글자로만 표시</div>
<p>※ 페이로드가 URL의 <code>#</code> 뒤에 있으므로 <b>서버로 전송되지 않습니다.</b> 터미널 로그를 확인하세요
(C가 Burp HTTP history에서 확인한 것과 같은 현상).</p>

<h2>2. Reflected XSS (서버 측 Output Encoding 비교)</h2>
<div class='box bad'><b>취약</b> <a href='/reflect-vuln?q={q(PAYLOAD_IMG)}'>④ 서버가 그대로 출력</a> → 실행됨</div>
<div class='box good'><b>방어</b> <a href='/reflect-safe?q={q(PAYLOAD_IMG)}'>⑤ html.escape() 후 출력</a> → 글자로만 표시</div>
<p>※ 이 경우 페이로드가 <code>?q=</code>에 실려 <b>서버로 전송됩니다</b> (터미널 로그에 보임).</p>
""")

DOM_VULN = page("DOM XSS - 취약", """
<h1>검색 결과 (취약)</h1>
<p>검색어: <span id='searchValue'></span></p>
<p><a href='/'>← 처음으로</a></p>
<script>
  // Juice Shop: this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
  // → Angular의 HTML 안전 검사를 끄고 [innerHTML]로 바인딩하는 것과 같은 구조
  const term = decodeURIComponent(location.hash.replace(/^#q=/, ''));
  document.getElementById('searchValue').innerHTML = term;   // ❌ 입력을 HTML로 해석
</script>
""")

DOM_SAFE = page("DOM XSS - 방어", """
<h1>검색 결과 (방어)</h1>
<p>검색어: <span id='searchValue'></span></p>
<p>적용: <code>textContent</code> (출력 인코딩) + <code>Content-Security-Policy</code> 헤더</p>
<p><a href='/'>← 처음으로</a></p>
<script src='/dom-safe.js'></script>
""")

DOM_SAFE_JS = """
const term = decodeURIComponent(location.hash.replace(/^#q=/, ''));
document.getElementById('searchValue').textContent = term;   // ✅ 입력을 '글자'로만 취급
"""


class Handler(BaseHTTPRequestHandler):
    def send(self, body, ctype="text/html; charset=utf-8", csp=False):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        if csp:
            self.send_header("Content-Security-Policy", CSP)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        term = parse_qs(url.query).get("q", [""])[0]
        if url.path == "/":
            self.send(INDEX)
        elif url.path == "/dom-vuln":
            self.send(DOM_VULN)
        elif url.path == "/dom-safe":
            self.send(DOM_SAFE, csp=True)
        elif url.path == "/dom-safe.js":
            self.send(DOM_SAFE_JS, "application/javascript; charset=utf-8", csp=True)
        elif url.path == "/reflect-vuln":
            # ❌ 사용자 입력을 그대로 HTML에 삽입
            self.send(page("Reflected - 취약", f"<h1>검색 결과 (취약)</h1><p>검색어: {term}</p><a href='/'>← 처음으로</a>"))
        elif url.path == "/reflect-safe":
            # ✅ Output Encoding: < > " ' & 를 HTML 엔티티로 변환
            self.send(page("Reflected - 방어",
                           f"<h1>검색 결과 (방어)</h1><p>검색어: {html.escape(term)}</p>"
                           f"<p>서버가 보낸 값: <code>{html.escape(html.escape(term))}</code></p><a href='/'>← 처음으로</a>"),
                      csp=True)
        else:
            self.send_error(404)

    def log_message(self, fmt, *args):
        # 서버가 실제로 받은 요청을 보여줌 → DOM XSS 페이로드는 여기에 나타나지 않음
        print(f"[서버가 받은 요청] {self.command} {self.path}")


if __name__ == "__main__":
    print(f"XSS 데모 서버: http://{HOST}:{PORT}  (Ctrl+C로 종료)")
    HTTPServer((HOST, PORT), Handler).serve_forever()
