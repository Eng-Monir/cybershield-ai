import csv,io,json,tempfile,threading,unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from demo import demo,event
from engine import normalize,parse_csv,correlate,fingerprint,FIELDS,csv_safe
from store import Store
from local_ai import review
from server import make_server
from evaluate import evaluate
def csv_text(rows):
    f=io.StringIO();w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows);return f.getvalue()
def corr(rows):return correlate([{**normalize(r),"id":i+1} for i,r in enumerate(rows)])
class EngineTests(unittest.TestCase):
    def test_benchmark(self):
        r=evaluate();self.assertEqual(r["passed"],r["scenarios"]);self.assertEqual(r["scenarios"],20)
    def test_demo(self):self.assertEqual(len(corr(demo())),4)
    def test_evidence(self):
        for a in corr(demo()):self.assertTrue(a["evidence_ids"]);self.assertTrue(all(1<=i<=len(demo()) for i in a["evidence_ids"]))
    def test_dedup_burst(self):self.assertEqual(len(corr([event(i,"login_failed") for i in range(10)])),1)
    def test_separate_bursts(self):self.assertEqual(len(corr([event(i,"login_failed") for i in [0,1,2,3,4,20,21,22,23,24]])),2)
    def test_empty(self):self.assertEqual(corr([]),[])
    def test_timezones(self):
        r=event(0,"login_failed");r["timestamp"]="2026-12-22T09:00:00-03:00";self.assertEqual(normalize(r)["timestamp"],event(0,"login_failed")["timestamp"])
    def test_missing_time_zone(self):
        r=event(0,"login_failed");r["timestamp"]="2026-12-22T09:00:00"
        with self.assertRaises(ValueError):normalize(r)
    def test_bad_ip(self):
        with self.assertRaises(ValueError):normalize(event(0,"login_failed",ip="invalid"))
    def test_ipv6(self):self.assertEqual(normalize(event(0,"file_access",ip="2001:db8::1"))["source_ip"],"2001:db8::1")
    def test_bad_kind(self):
        with self.assertRaises(ValueError):normalize(event(0,"unknown"))
    def test_bad_field(self):
        with self.assertRaises(ValueError):normalize(event(0,"file_access",detail="x"*241))
    def test_control_chars(self):
        with self.assertRaises(ValueError):normalize(event(0,"file_access",detail="a\nb"))
    def test_missing_field(self):
        r=event(0,"file_access");del r["account"]
        with self.assertRaises(ValueError):normalize(r)
    def test_csv(self):self.assertEqual(parse_csv(csv_text(demo())),[normalize(r) for r in demo()])
    def test_csv_bom(self):self.assertEqual(len(parse_csv("\ufeff"+csv_text(demo()))),len(demo()))
    def test_csv_invalid_header(self):
        with self.assertRaises(ValueError):parse_csv("foo,bar\n1,2")
    def test_csv_extra_column(self):
        with self.assertRaises(ValueError):parse_csv(csv_text(demo()).strip()+",extra\n")
    def test_csv_empty(self):
        with self.assertRaises(ValueError):parse_csv(csv_text([]))
    def test_csv_size(self):
        with self.assertRaises(ValueError):parse_csv("x"*512001)
    def test_csv_row_limit(self):
        with self.assertRaises(ValueError):parse_csv(csv_text([event(i,"file_access") for i in range(1001)]))
    def test_fingerprint(self):self.assertEqual(fingerprint(normalize(event(0,"file_access"))),fingerprint(normalize(event(0,"file_access",account="ANALISTA.DEMO"))))
    def test_csv_injection(self):
        for s in ["=2+2","+cmd","-2","@abc","  =cmd","\tbad"]:self.assertTrue(csv_safe(s).startswith("'"))
class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.st=Store(Path(self.tmp.name)/"db.sqlite")
    def tearDown(self):self.tmp.cleanup()
    def test_empty(self):self.assertEqual(self.st.dashboard()["total_events"],0)
    def test_ingest(self):
        r=self.st.ingest(demo());self.assertEqual(r,{"added":11,"duplicates":0,"alerts_created":4})
    def test_idempotence(self):
        self.st.ingest(demo());r=self.st.ingest(demo());self.assertEqual(r,{"added":0,"duplicates":11,"alerts_created":0})
    def test_invalid_atomic(self):
        with self.assertRaises(ValueError):self.st.ingest([demo()[0],event(0,"unknown")])
        self.assertEqual(self.st.dashboard()["total_events"],0)
    def test_capacity_rollback(self):
        with patch("store.MAX_EVENTS",2):
            with self.assertRaises(ValueError):self.st.ingest(demo())
        self.assertEqual(self.st.dashboard()["total_events"],0)
    def test_incremental(self):
        self.st.ingest(demo()[:4]);self.assertEqual(self.st.dashboard()["total_alerts"],0);self.st.ingest(demo()[4:]);self.assertEqual(self.st.dashboard()["total_alerts"],4)
    def test_transition(self):
        self.st.ingest(demo());aid=self.st.dashboard()["alerts"][0]["id"];a=self.st.transition(aid,"Em análise","Revisão iniciada");self.assertEqual(a["status"],"Em análise");a=self.st.transition(aid,"Resolvido","Caso verificado");self.assertEqual(len(a["history"]),3)
    def test_reopen(self):
        self.st.ingest(demo());aid=1;self.st.transition(aid,"Falso positivo","Atividade autorizada");self.assertEqual(self.st.transition(aid,"Aberto","Revisar novamente")["status"],"Aberto")
    def test_invalid_transition(self):
        self.st.ingest(demo())
        with self.assertRaises(ValueError):self.st.transition(1,"Aberto","sem mudança")
    def test_invalid_note(self):
        self.st.ingest(demo())
        with self.assertRaises(ValueError):self.st.transition(1,"Resolvido","")
    def test_status_preserved(self):
        self.st.ingest(demo());self.st.transition(1,"Resolvido","Caso verificado");self.st.ingest(demo());self.assertEqual(self.st.detail(1)["status"],"Resolvido")
    def test_missing(self):
        with self.assertRaises(KeyError):self.st.detail(999)
    def test_persist(self):
        self.st.ingest(demo());self.assertEqual(Store(self.st.path).dashboard()["total_alerts"],4)
    def test_export(self):
        self.st.ingest([event(0,"malware_detected",account="=foo")]);row=list(csv.DictReader(io.StringIO(self.st.export_alerts())))[0];self.assertEqual(row["account"],"'=foo")
    def test_evidence_integrity(self):
        self.st.ingest(demo())
        for a in self.st.dashboard()["alerts"]:self.assertTrue(self.st.detail(a["id"])["evidence"])
class Fake:
    def __init__(self,obj):self.obj=obj;self.request=None
    def open(self,req,timeout):
        self.request=req;return io.BytesIO(json.dumps(self.obj).encode())
class AITests(unittest.TestCase):
    def setUp(self):self.alert={"rule":"AUTH_BURST","severity":"Alta","evidence":[{"event_type":"login_failed","detail":"private secret","source_ip":"192.0.2.1","account":"secret"}]}
    def test_valid(self):
        f=Fake({"response":json.dumps({"next_step":"revisar_autenticacao"})});r=review(self.alert,opener=f);self.assertEqual(r["mode"],"generative-local");p=json.loads(f.request.data);self.assertNotIn("secret",p["prompt"]);self.assertNotIn("192.0.2.1",p["prompt"]);self.assertEqual(f.request.full_url,"http://127.0.0.1:11434/api/generate");self.assertFalse(p["stream"])
    def test_invalid_json(self):
        with self.assertRaises(RuntimeError):review(self.alert,opener=Fake({"response":"not json"}))
    def test_invalid_enum(self):
        with self.assertRaises(RuntimeError):review(self.alert,opener=Fake({"response":'{"next_step":"anything"}'}))
    def test_truncated(self):
        with self.assertRaises(RuntimeError):review(self.alert,opener=Fake({"done_reason":"length","response":'{"next_step":"verificar_contexto"}'}))
    def test_cloud(self):
        with self.assertRaises(ValueError):review(self.alert,model="cloud-model")
    def test_extra_field(self):
        with self.assertRaises(RuntimeError):review(self.alert,opener=Fake({"response":'{"next_step":"verificar_contexto","extra":1}'}))
class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.st=Store(Path(cls.tmp.name)/"db");cls.st.ingest(demo())
        def failed(a):raise RuntimeError("Ollama indisponível.")
        cls.srv=make_server(cls.st,0,failed);cls.base="http://127.0.0.1:"+str(cls.srv.server_port)
        cls.thread=threading.Thread(target=cls.srv.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown();cls.srv.server_close();cls.thread.join();cls.tmp.cleanup()
    def request(self,path,body=None,headers=None):
        h=dict(headers or {})
        if body is not None:h.setdefault("Content-Type","application/json")
        return urlopen(Request(self.base+path,data=None if body is None else json.dumps(body).encode(),headers=h),timeout=5)
    def test_dashboard(self):
        with self.request("/api/dashboard") as r:self.assertEqual(json.load(r)["total_events"],11)
    def test_static(self):
        for path in ["/","/app.css","/app.js"]:
            with self.request(path) as r:self.assertEqual(r.status,200);self.assertTrue(r.read());self.assertIn("default-src 'self'",r.headers["Content-Security-Policy"])
    def test_events(self):
        with self.request("/api/events") as r:self.assertEqual(len(json.load(r)),11)
    def test_detail(self):
        with self.request("/api/alerts/1") as r:self.assertTrue(json.load(r)["evidence"])
    def test_bad_route(self):
        with self.assertRaises(HTTPError) as e:self.request("/server.py")
        self.assertEqual(e.exception.code,404)
    def test_invalid_host(self):
        with self.assertRaises(HTTPError) as e:self.request("/api/dashboard",headers={"Host":"evil.test"})
        self.assertEqual(e.exception.code,403)
    def test_cross_origin(self):
        with self.assertRaises(HTTPError) as e:self.request("/api/demo",{},{"Origin":"https://evil.test"})
        self.assertEqual(e.exception.code,403)
    def test_invalid_payload(self):
        with self.assertRaises(HTTPError) as e:self.request("/api/import",[])
        self.assertEqual(e.exception.code,400)
    def test_import(self):
        with self.request("/api/import",{"csv":csv_text(demo())}) as r:self.assertEqual(json.load(r)["added"],0)
    def test_demo(self):
        with self.request("/api/demo",{}) as r:self.assertEqual(json.load(r)["duplicates"],11)
    def test_review_fallback(self):
        old=self.st.detail(1)["status"]
        with self.request("/api/alerts/1/review",{}) as r:self.assertEqual(json.load(r)["mode"],"rules-only")
        self.assertEqual(self.st.detail(1)["status"],old)
    def test_status(self):
        with self.request("/api/alerts/1/status",{"status":"Em análise","note":"Teste HTTP"}) as r:self.assertEqual(json.load(r)["status"],"Em análise")
    def test_export(self):
        with self.request("/api/export") as r:self.assertIn("attachment",r.headers["Content-Disposition"]);self.assertEqual(len(list(csv.DictReader(io.StringIO(r.read().decode("utf-8-sig"))))),4)
    def test_missing(self):
        with self.assertRaises(HTTPError) as e:self.request("/api/alerts/999")
        self.assertEqual(e.exception.code,404)
if __name__=="__main__":unittest.main()
