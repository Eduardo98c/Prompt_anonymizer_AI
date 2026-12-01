import json, threading, re
from http.server import BaseHTTPRequestHandler, HTTPServer
CALLS=[]
DELAY=[0.0]
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,obj):
        b=json.dumps(obj).encode(); self.send_response(200); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path=="/api/tags": self._send({"models":[{"name":"llama3.2:3b"},{"name":"qwen2.5:7b"}]})
        elif self.path=="/v1/models": self._send({"data":[{"id":"local-model"}]})
        else: self.send_response(404); self.end_headers()
    def do_POST(self):
        n=int(self.headers["Content-Length"]); body=json.loads(self.rfile.read(n)); CALLS.append((self.path,body))
        import time; time.sleep(DELAY[0])
        msgs=body["messages"]; sysm=msgs[0]["content"]; user=msgs[1]["content"]
        items=[]
        for w,t in (("Progetto Aurora","sistema"),("Contoso S.p.A.","azienda"),("Luigi Bianchi","persona")):
            if w in user: items.append({"text":w,"type":t,"why":"test"})
        items+= [{"text":"Inventato XYZ","type":"altro"},{"text":"10.1.1.1","type":"id"}]
        content="Ecco: "+json.dumps({"items":items})+" fine"    # rumore attorno al JSON
        if self.path=="/api/chat": self._send({"message":{"content":content}})
        else: self._send({"choices":[{"message":{"content":content}}]})
def start(port=0):
    srv=HTTPServer(("127.0.0.1",port),H); threading.Thread(target=srv.serve_forever,daemon=True).start(); return srv
