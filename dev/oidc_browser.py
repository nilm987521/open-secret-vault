#!/usr/bin/env python3
"""模擬使用者在瀏覽器完成 Dex 登入，印出瀏覽器最後被導向的 callback 網址。

用法：oidc_browser.py <auth_url> <callback 網址前綴> [登入的 email，預設 admin@example.com]
auth_url 中的主機是 compose 網路內的 dex:5556；這裡改連 127.0.0.1 並保留 Host 標頭。
"""
import http.cookiejar, re, sys, urllib.error, urllib.parse, urllib.request

auth_url, prefix = sys.argv[1], sys.argv[2]
email = sys.argv[3] if len(sys.argv) > 3 else "admin@example.com"
INTERNAL, LOCAL = "dex:5556", "127.0.0.1:5556"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar))

def fetch(url, data=None):
    req = urllib.request.Request(url.replace(INTERNAL, LOCAL), data=data)
    req.add_header("Host", INTERNAL)
    try:
        return opener.open(req)
    except urllib.error.HTTPError as e:
        return e

url, data = auth_url, None
for _ in range(15):
    r = fetch(url, data)
    data = None
    if r.code in (301, 302, 303, 307):
        loc = urllib.parse.urljoin(url, r.headers["Location"])
        if loc.startswith(prefix):
            print(loc)
            sys.exit(0)
        url = loc
        continue
    body = r.read().decode()
    form = re.search(r'<form[^>]*action="([^"]+)"', body)
    if not form:
        sys.exit("unexpected page from the identity provider")
    url = urllib.parse.urljoin(url, form.group(1).replace("&amp;", "&"))
    data = urllib.parse.urlencode({"login": email, "password": "password"}).encode()
sys.exit("too many redirects")
