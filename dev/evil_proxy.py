#!/usr/bin/env python3
"""惡意伺服器：擋在真實 OpenBao 前面，把回應改成它想要的樣子（只供 e2e-sharing.sh 使用）。

用法：evil_proxy.py <監聽埠> <上游位址 host:port> <規則檔>
規則檔（JSON）在每個請求時重新讀取，所以腳本可以隨時開關攻擊：
  {"vault": ["swap_member_key:<entity>", "clear_rotation_pending", "drop_former_members"],
   "inject": {"<item id>": {<偽造的 Item 版本紀錄>}}}
沒有規則時就是原封不動的轉發。這個代理沒有任何金鑰，也不會寫入上游的儲存內容：
它能做的，就是任何能攔截或控制 OpenBao 回應的人能做的事。
"""
import base64, http.client, json, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, upstream, rules_path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
host, uport = upstream.split(":")

def rules():
    try:
        with open(rules_path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def tamper(path, query, body):
    r = rules()
    m = re.fullmatch(r"/v1/osv/vaults/([0-9a-f]{32})", path)
    if m and body.get("data"):
        d = body["data"]
        for op in r.get("vault", []):
            if op.startswith("swap_member_key:"):
                who = op.split(":", 1)[1]
                for mem in d.get("members", []):
                    if mem["entity"] == who:
                        mem["public_key"] = base64.b64encode(bytes([0x42]) * 32).decode()
            elif op == "clear_rotation_pending":
                d["rotation_pending"] = False
            elif op == "drop_former_members":
                d["former_members"] = []
    m = re.fullmatch(r"/v1/osv/vaults/[0-9a-f]{32}/items/([0-9a-f]{32})", path)
    if m and "version=" not in query and m.group(1) in r.get("inject", {}):
        body = {"data": r["inject"][m.group(1)]}
    return body

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else None
        c = http.client.HTTPConnection(host, uport, timeout=30)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "accept-encoding")}
        c.request(self.command, self.path, body=data, headers=hdrs)
        resp = c.getresponse()
        payload, status = resp.read(), resp.status
        path, _, query = self.path.partition("?")
        if self.command == "GET":
            try:
                parsed = json.loads(payload) if payload else {}
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                before = json.dumps(parsed, sort_keys=True)
                new = tamper(path, query, parsed)   # 可能就地修改 parsed
                if json.dumps(new, sort_keys=True) != before:
                    payload, status = json.dumps(new).encode(), 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    do_GET = do_PUT = do_POST = do_DELETE = handle_any
    def log_message(self, *a):
        pass

ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
