"""Fictional records only; documentation IP ranges, no live systems."""
from datetime import datetime,timedelta,timezone
BASE=datetime(2026,12,22,12,0,tzinfo=timezone.utc)
def event(minute, kind, ip="192.0.2.10", account="analista.demo", asset="portal-demo", detail="Evento simulado."):
    return dict(timestamp=(BASE+timedelta(minutes=minute)).isoformat(timespec="seconds"),event_type=kind,source_ip=ip,account=account,asset=asset,detail=detail)
def demo():
    return ([event(i,"login_failed",detail="Falha de autenticação simulada.") for i in range(5)]
        +[event(5,"login_success",detail="Sucesso após falhas; verificar legitimidade."),
          event(6,"file_access",ip="198.51.100.20",account="leitor.demo",asset="arquivos-demo"),
          event(8,"malware_detected",ip="203.0.113.7",account="usuario.demo",asset="estacao-demo",detail="Sinal de proteção simulado."),
          event(12,"privilege_changed",ip="192.0.2.80",account="admin.demo",asset="diretorio-demo"),
          event(13,"service_error",ip="192.0.2.33",account="servico.demo",asset="app-demo"),
          event(15,"login_success",ip="198.51.100.20",account="leitor.demo",asset="arquivos-demo")])
