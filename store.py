"""SQLite persistence; imports atomic and deduplicated, investigation history retained."""
import csv, io, json, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from engine import normalize, fingerprint, correlate, MAX_EVENTS, MAX_BATCH, csv_safe

STATUSES = ("Aberto", "Em análise", "Resolvido", "Falso positivo")
TRANSITIONS = {"Aberto": ("Em análise", "Resolvido", "Falso positivo"),
               "Em análise": ("Resolvido", "Falso positivo"), "Resolvido": ("Aberto",), "Falso positivo": ("Aberto",)}
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,event_type TEXT NOT NULL,source_ip TEXT NOT NULL,account TEXT NOT NULL,asset TEXT NOT NULL,detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,signature TEXT UNIQUE NOT NULL,rule TEXT NOT NULL,
                severity TEXT NOT NULL,title TEXT NOT NULL,guidance TEXT NOT NULL,evidence_ids TEXT NOT NULL,
                timestamp TEXT NOT NULL,asset TEXT NOT NULL,account TEXT NOT NULL,source_ip TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Aberto');
            CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,alert_id INTEGER NOT NULL REFERENCES alerts(id),timestamp TEXT NOT NULL,
                old_status TEXT NOT NULL,new_status TEXT NOT NULL,note TEXT NOT NULL);
            """)
    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA foreign_keys=ON")
            with c:
                yield c
        finally:
            c.close()
    def ingest(self, rows):
        if not isinstance(rows,list) or not 1<=len(rows)<=MAX_BATCH:
            raise ValueError("Informe de 1 a 1.000 eventos.")
        rows = [normalize(r) for r in rows]
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            total = c.execute("SELECT count(*) FROM events").fetchone()[0]
            added = 0
            for r in rows:
                cur = c.execute("INSERT OR IGNORE INTO events(fingerprint,timestamp,event_type,source_ip,account,asset,detail) VALUES(?,?,?,?,?,?,?)",
                    (fingerprint(r),r["timestamp"],r["event_type"],r["source_ip"],r["account"],r["asset"],r["detail"]))
                added += cur.rowcount
                if total+added > MAX_EVENTS:
                    raise ValueError("Limite de 5.000 eventos atingido; importação revertida.")
            events = [dict(r) for r in c.execute("SELECT * FROM events")]
            n = 0
            for a in correlate(events):
                cur = c.execute("""INSERT OR IGNORE INTO alerts(signature,rule,severity,title,guidance,evidence_ids,timestamp,asset,account,source_ip)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""",(a["signature"],a["rule"],a["severity"],a["title"],a["guidance"],json.dumps(a["evidence_ids"]),a["timestamp"],a["asset"],a["account"],a["source_ip"]))
                n += cur.rowcount
                if cur.rowcount:
                    c.execute("INSERT INTO history(alert_id,timestamp,old_status,new_status,note) VALUES(?,?,?,?,?)",(cur.lastrowid,now(),"","Aberto","Alerta identificado por regra."))
            return dict(added=added,duplicates=len(rows)-added,alerts_created=n)
    def dashboard(self):
        with self.connect() as c:
            alerts = [dict(r) for r in c.execute("SELECT id,rule,severity,title,timestamp,asset,account,source_ip,status FROM alerts ORDER BY timestamp DESC,id DESC")]
            counts = {r[0]:r[1] for r in c.execute("SELECT event_type,count(*) FROM events GROUP BY event_type")}
            return dict(total_events=sum(counts.values()),total_alerts=len(alerts),
                        open_alerts=sum(a["status"] in ("Aberto","Em análise") for a in alerts),
                        critical_open=sum(a["severity"]=="Crítica" and a["status"] in ("Aberto","Em análise") for a in alerts),
                        resolved=sum(a["status"]=="Resolvido" for a in alerts),
                        counts=counts, alerts=alerts)
    def event_list(self):
        with self.connect() as c:
            return [dict(r) for r in c.execute("SELECT id,timestamp,event_type,source_ip,account,asset,detail FROM events ORDER BY timestamp DESC,id DESC LIMIT 200")]
    def detail(self, aid):
        with self.connect() as c:
            row = c.execute("SELECT * FROM alerts WHERE id=?",(aid,)).fetchone()
            if not row: raise KeyError(aid)
            a = dict(row)
            ids = json.loads(a.pop("evidence_ids"))
            placeholders = ",".join("?" for _ in ids)
            evidence = [dict(r) for r in c.execute(f"SELECT id,timestamp,event_type,source_ip,account,asset,detail FROM events WHERE id IN ({placeholders}) ORDER BY timestamp,id",ids)]
            history = [dict(r) for r in c.execute("SELECT timestamp,old_status,new_status,note FROM history WHERE alert_id=? ORDER BY id DESC",(aid,))]
            return {**a,"evidence":evidence,"history":history,"transitions":TRANSITIONS[a["status"]]}
    def transition(self, aid, status, note):
        if not isinstance(status,str) or status not in STATUSES or not isinstance(note,str) or not 3<=len(note.strip())<=500 or any(ord(c)<32 for c in note):
            raise ValueError("Informe status válido e justificativa de 3 a 500 caracteres.")
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("SELECT status FROM alerts WHERE id=?",(aid,)).fetchone()
            if not row: raise KeyError(aid)
            old=row["status"]
            if status not in TRANSITIONS[old]:raise ValueError("Transição não permitida.")
            c.execute("UPDATE alerts SET status=? WHERE id=?",(status,aid))
            c.execute("INSERT INTO history(alert_id,timestamp,old_status,new_status,note) VALUES(?,?,?,?,?)",(aid,now(),old,status,note.strip()))
        return self.detail(aid)
    def export_alerts(self):
        out=io.StringIO(newline="")
        w=csv.writer(out)
        keys=("id","timestamp","rule","severity","title","asset","account","source_ip","status")
        w.writerow(keys)
        for a in self.dashboard()["alerts"]:
            w.writerow(csv_safe(a[k]) for k in keys)
        return out.getvalue()
