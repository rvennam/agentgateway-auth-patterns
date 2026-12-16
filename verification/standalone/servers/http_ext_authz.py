from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_any(self):
        tok = self.headers.get('x-ext-token') or ''
        auth = self.headers.get('authorization') or ''
        if tok == 'letmein' or auth == 'Bearer letmein':
            self.send_response(200); self.send_header('x-ext-user', 'alice@ext'); self.send_header('Authorization', 'Bearer from-ext-authz'); self.end_headers(); self.wfile.write(b'ok')
        else:
            self.send_response(403); self.end_headers(); self.wfile.write(b'denied')
    do_GET = do_any; do_POST = do_any
    def log_message(self, *a): pass
import sys
HTTPServer(('127.0.0.1',int(sys.argv[1]) if len(sys.argv)>1 else 18001), H).serve_forever()
