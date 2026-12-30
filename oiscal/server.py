"""Loopback-only experimental webhook receiver; deploy behind a separately secured TLS ingress."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .github import MAX_BODY


def make_server(observer,port=8765):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup();self.connection.settimeout(5)
        def log_message(self,*args):pass  # no raw payloads, URLs, tokens or headers
        def reply(self,status,body):
            raw=json.dumps(body).encode()
            self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        def do_POST(self):
            if self.path!='/webhook':self.reply(404,{'ok':False});return
            try:
                if self.headers.get('Transfer-Encoding'):raise ValueError('Chunked requests unsupported')
                lengths=self.headers.get_all('Content-Length',[])
                if len(lengths)!=1:raise ValueError('One Content-Length required')
                length=int(lengths[0])
                if not 0<length<=MAX_BODY:raise ValueError('Invalid body length')
                fields={}
                for key in ('X-Hub-Signature-256','X-GitHub-Delivery','X-GitHub-Event'):
                    values=self.headers.get_all(key,[])
                    if len(values)!=1:raise ValueError('Missing or ambiguous header')
                    fields[key]=values[0]
                raw=self.rfile.read(length)
                if len(raw)!=length:raise ValueError('Incomplete body')
                result=observer.ingest(raw,fields['X-Hub-Signature-256'],fields['X-GitHub-Delivery'],fields['X-GitHub-Event'])
                self.reply(200,{'ok':True,'duplicate':result.get('duplicate',False)})
            except (ValueError,KeyError,TypeError):self.reply(400,{'ok':False,'reason':'invalid_or_conflicting_delivery'})
            except (OSError,RuntimeError):self.reply(503,{'ok':False,'reason':'recorder_unavailable'})
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler);server.daemon_threads=True
    return server


def serve(observer,port=8765):
    server=make_server(observer,port)
    print(json.dumps({'listening':'127.0.0.1','port':server.server_port,'path':'/webhook','production':False}),flush=True)
    try:server.serve_forever()
    finally:server.server_close()
