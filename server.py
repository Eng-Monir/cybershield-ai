"""CyberShield AI — local-only dashboard and JSON API."""
import json,os,re,socket,sys,threading,webbrowser
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from engine import parse_csv
from store import Store
from demo import demo
from local_ai import review
ROOT=Path(__file__).resolve().parent
STATIC={"/":("index.html","text/html"),"/app.css":("app.css","text/css"),"/app.js":("app.js","application/javascript")}
def make_server(store,port=8790,ai=review):
    ai_lock=threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)
        def respond(self,data,ctype,status=200,download=False):
            self.send_response(status)
            self.send_header("Content-Type",ctype+"; charset=utf-8")
            self.send_header("Content-Length",str(len(data)))
            for k,v in {"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer",
                        "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"}.items():self.send_header(k,v)
            if download:self.send_header("Content-Disposition",'attachment; filename="cybershield_alertas.csv"')
            self.end_headers()
            try:self.wfile.write(data)
            except (BrokenPipeError,ConnectionResetError):pass
        def result(self,data,status=200):
            self.respond(json.dumps(data,ensure_ascii=False).encode(),"application/json",status)
        def route(self,method):
            try:
                hosts={f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}"}
                if self.headers.get("Host") not in hosts:raise PermissionError("Host inválido.")
                if method!="GET":
                    if self.headers.get("Origin") not in (None,*["http://"+h for h in hosts]) or self.headers.get("Sec-Fetch-Site")=="cross-site":raise PermissionError("Origem inválida.")
                    if self.headers.get("Content-Type","").split(";")[0]!="application/json":raise ValueError("Use JSON.")
                    n=int(self.headers.get("Content-Length","0"))
                    if not 0<n<=1_100_000:raise ValueError("Tamanho de requisição inválido.")
                    p=json.loads(self.rfile.read(n))
                    if not isinstance(p,dict):raise ValueError("Objeto JSON esperado.")
                path=urlsplit(self.path).path
                m=re.fullmatch(r"/api/alerts/([1-9][0-9]{0,8})(?:/(review|status))?",path)
                if method=="GET":
                    if path in STATIC:
                        name,ctype=STATIC[path];return self.respond((ROOT/"static"/name).read_bytes(),ctype)
                    if path=="/api/dashboard":return self.result(store.dashboard())
                    if path=="/api/events":return self.result(store.event_list())
                    if path=="/api/export":return self.respond(store.export_alerts().encode("utf-8-sig"),"text/csv",download=True)
                    if m and m[2] is None:return self.result(store.detail(int(m[1])))
                elif method=="POST":
                    if path=="/api/demo":return self.result(store.ingest(demo()),201)
                    if path=="/api/import":return self.result(store.ingest(parse_csv(p.get("csv"))),201)
                    if m and m[2]=="status":return self.result(store.transition(int(m[1]),p.get("status"),p.get("note")))
                    if m and m[2]=="review":
                        a=store.detail(int(m[1]))
                        if not ai_lock.acquire(False):return self.result({"error":"Já existe uma revisão em andamento."},409)
                        try:
                            try:return self.result(ai(a))
                            except (RuntimeError,ValueError) as exc:return self.result({"mode":"rules-only","warning":str(exc),"suggestion":a["guidance"]})
                        finally:ai_lock.release()
                return self.result({"error":"Rota inexistente."},404)
            except PermissionError as exc:return self.result({"error":str(exc)},403)
            except KeyError:return self.result({"error":"Alerta não encontrado."},404)
            except (ValueError,UnicodeError,OverflowError) as exc:return self.result({"error":str(exc)},400)
            except (socket.timeout,TimeoutError):return self.result({"error":"Tempo esgotado na leitura."},408)
            except Exception:return self.result({"error":"Erro interno."},500)
        def do_GET(self):self.route("GET")
        def do_POST(self):self.route("POST")
    return ThreadingHTTPServer(("127.0.0.1",port),Handler)
if __name__=="__main__":
    st=Store(os.environ.get("CYBERSHIELD_DB",str(ROOT/"data/cybershield.db")))
    srv=make_server(st,int(os.environ.get("CYBERSHIELD_PORT","8790")))
    url=f"http://127.0.0.1:{srv.server_port}"
    print(f"CyberShield AI: {url}\nCtrl+C para encerrar.",flush=True)
    if "--open" in sys.argv:threading.Timer(.6,lambda:webbrowser.open(url)).start()
    try:srv.serve_forever()
    except KeyboardInterrupt:pass
    finally:srv.server_close()
