"""Deterministic defensive correlation for normalized, synthetic security events."""
import csv
import hashlib
import io
import ipaddress
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

KINDS = ("login_failed", "login_success", "malware_detected", "privilege_changed", "service_error", "file_access")
FIELDS = ("timestamp", "event_type", "source_ip", "account", "asset", "detail")
MAX_BATCH = 1000
MAX_EVENTS = 5000
RULES = {
    "AUTH_BURST": ("Alta", "Falhas repetidas de autenticação", "Revisar registros de autenticação e confirmar atividade com o responsável."),
    "AUTH_SUCCESS_AFTER_FAILURES": ("Crítica", "Sucesso após múltiplas falhas", "Confirmar a legitimidade da sessão e encaminhar para investigação."),
    "MALWARE_SIGNAL": ("Alta", "Sinal de malware informado", "Validar o alerta na ferramenta de proteção e encaminhar para análise."),
    "PRIVILEGE_CHANGE": ("Normal", "Alteração de privilégios", "Conferir autorização e registro da alteração."),
}
def stamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("Timestamp inválido; use ISO 8601 com fuso.")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError()
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OverflowError) as exc:
        raise ValueError("Timestamp inválido; use ISO 8601 com fuso.") from exc

def normalize(row):
    if not isinstance(row, dict) or set(row) != set(FIELDS):
        raise ValueError("Campos obrigatórios: " + ", ".join(FIELDS))
    result = {"timestamp": stamp(row["timestamp"])}
    if row["event_type"] not in KINDS:
        raise ValueError("Tipo de evento desconhecido.")
    result["event_type"] = row["event_type"]
    try:
        if not isinstance(row["source_ip"], str) or "%" in row["source_ip"]:
            raise ValueError()
        result["source_ip"] = str(ipaddress.ip_address(row["source_ip"]))
    except ValueError as exc:
        raise ValueError("Endereço IP inválido.") from exc
    for key, limit in (("account", 80), ("asset", 80), ("detail", 240)):
        val = row[key]
        if not isinstance(val, str) or len(val) > limit or any(ord(c) < 32 or ord(c)==127 for c in val):
            raise ValueError("Campo inválido: " + key)
        result[key] = val.strip()
        if key != "detail" and not result[key]:
            raise ValueError("Campo vazio: " + key)
    result["account"] = result["account"].casefold()
    result["asset"] = result["asset"].casefold()
    return result

def parse_csv(raw):
    if not isinstance(raw, str) or not 0 < len(raw.encode("utf-8")) <= 512_000:
        raise ValueError("CSV vazio ou acima de 512 KB.")
    try:
        reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff")), strict=True)
        if not reader.fieldnames or len(reader.fieldnames) != len(FIELDS) or set(reader.fieldnames) != set(FIELDS):
            raise ValueError("Cabeçalho CSV inválido. Use o arquivo de exemplo.")
        rows = []
        for row in reader:
            if len(rows) >= MAX_BATCH:
                raise ValueError("Máximo de 1.000 eventos por importação.")
            rows.append(normalize(row))
        if not rows:
            raise ValueError("CSV sem eventos.")
        return rows
    except csv.Error as exc:
        raise ValueError("CSV malformado.") from exc

def fingerprint(row):
    return hashlib.sha256(json.dumps({k: row[k] for k in FIELDS}, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

def correlate(events):
    """One burst per rolling episode; evidence IDs are immutable; no active scanning."""
    events = sorted(events, key=lambda r: (r["timestamp"], r["id"]))
    windows = defaultdict(deque)
    last_burst = {}
    alerts = []
    def emit(rule, evidence):
        severity, title, guidance = RULES[rule]
        ids = [e["id"] for e in evidence]
        key = hashlib.sha256((rule + ":" + ",".join(map(str, ids))).encode()).hexdigest()
        last = evidence[-1]
        alerts.append(dict(signature=key, rule=rule, severity=severity, title=title, guidance=guidance,
                           evidence_ids=ids, timestamp=last["timestamp"], asset=last["asset"],
                           account=last["account"], source_ip=last["source_ip"]))
    for event in events:
        t = datetime.fromisoformat(event["timestamp"])
        kind = event["event_type"]
        key = (event["source_ip"], event["account"], event["asset"])
        if kind in ("login_failed", "login_success"):
            q = windows[key]
            while q and t - q[0][0] > timedelta(minutes=10):
                q.popleft()
            if kind == "login_failed":
                q.append((t, event))
                if len(q) >= 5 and (key not in last_burst or t - last_burst[key] > timedelta(minutes=10)):
                    emit("AUTH_BURST", [e for _, e in list(q)[-5:]])
                    last_burst[key] = t
            else:
                if len(q) >= 5:
                    emit("AUTH_SUCCESS_AFTER_FAILURES", [e for _, e in list(q)[-5:]] + [event])
                q.clear()
                last_burst.pop(key, None)
        elif kind == "malware_detected":
            emit("MALWARE_SIGNAL", [event])
        elif kind == "privilege_changed":
            emit("PRIVILEGE_CHANGE", [event])
    return alerts

def csv_safe(value):
    s = str(value)
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")) else s
