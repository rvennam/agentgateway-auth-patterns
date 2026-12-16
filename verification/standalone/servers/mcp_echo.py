import json
from http.server import BaseHTTPRequestHandler, HTTPServer
TOOLS=[{"name":"headers","description":"echo request headers","inputSchema":{"type":"object","properties":{}}}]
class H(BaseHTTPRequestHandler):
    def send(self, code, obj):
        b=json.dumps(obj).encode(); self.send_response(code); self.send_header('content-type','application/json'); self.send_header('content-length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self.send(405, {"error":"use POST"})
    def do_DELETE(self): self.send_response(200); self.end_headers()
    def do_POST(self):
        n=int(self.headers.get('content-length') or 0); req=json.loads(self.rfile.read(n) or b'{}'); m=req.get('method'); i=req.get('id')
        if m=='initialize': self.send(200, {"jsonrpc":"2.0","id":i,"result":{"protocolVersion":req['params'].get('protocolVersion','2025-06-18'),"capabilities":{"tools":{}},"serverInfo":{"name":"mcp-echo","version":"1"}}})
        elif m=='tools/list': self.send(200, {"jsonrpc":"2.0","id":i,"result":{"tools":TOOLS}})
        elif m=='tools/call':
            hdrs={k:v for k,v in self.headers.items() if k.lower() in ('authorization','x-user','x-forwarded-for','host')}
            self.send(200, {"jsonrpc":"2.0","id":i,"result":{"content":[{"type":"text","text":json.dumps(hdrs)}]}})
        elif m and m.startswith('notifications/'): self.send_response(202); self.end_headers()
        else: self.send(200, {"jsonrpc":"2.0","id":i,"error":{"code":-32601,"message":"unknown method "+str(m)}})
    def log_message(self,*a): pass
import sys
HTTPServer(('127.0.0.1',int(sys.argv[1]) if len(sys.argv)>1 else 13001),H).serve_forever()
