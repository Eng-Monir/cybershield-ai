"""Optional local review with rule-specific, server-validated catalogue choices."""
import json
import os
from collections import Counter
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from engine import KINDS, RULES

RULE_OPTIONS = {
    "AUTH_BURST": ("revisar_autenticacao", "verificar_contexto_autenticacao"),
    "AUTH_SUCCESS_AFTER_FAILURES": ("revisar_autenticacao", "confirmar_legitimidade_sessao"),
    "MALWARE_SIGNAL": ("validar_alerta_protecao", "correlacionar_sinal_protecao"),
    "PRIVILEGE_CHANGE": ("conferir_autorizacao", "revisar_registro_mudanca"),
}
LABELS = {
    "revisar_autenticacao": "Revisar os registros de autenticação e confirmar a legitimidade da atividade.",
    "verificar_contexto_autenticacao": "Conferir as falhas com o responsável pela conta e avaliar o contexto da autenticação.",
    "confirmar_legitimidade_sessao": "Confirmar a legitimidade da sessão bem-sucedida após as falhas e encaminhar para investigação.",
    "validar_alerta_protecao": "Validar o sinal na ferramenta de proteção e encaminhar para análise.",
    "correlacionar_sinal_protecao": "Conferir os registros da ferramenta de proteção e relacionar o sinal às evidências do ativo.",
    "conferir_autorizacao": "Conferir a autorização e o registro da alteração de privilégios.",
    "revisar_registro_mudanca": "Comparar a alteração de privilégios com a solicitação de mudança aprovada.",
}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def unique_object(pairs):
    """Reject ambiguous duplicate JSON keys instead of silently taking the last."""
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("Chave JSON repetida.")
        obj[k] = v
    return obj

def review(alert, opener=None, model=None):
    model = model or os.environ.get("CYBERSHIELD_MODEL", "qwen2.5:0.5b")
    if model != "qwen2.5:0.5b":
        raise ValueError("Esta versão utiliza apenas qwen2.5:0.5b local.")
    rule = alert.get("rule")
    if not isinstance(rule, str) or rule not in RULE_OPTIONS:
        raise ValueError("Regra sem catálogo de revisão por IA. Use a orientação por regras.")
    # Only known event types are transmitted; raw logs and identifiers stay local.
    if alert.get("severity") != RULES[rule][0]:
        raise ValueError("Severidade incompatível com a regra.")
    counts = Counter()
    for e in alert["evidence"]:
        kind = e["event_type"]
        if kind not in KINDS:
            raise ValueError("Tipo de evidência inválido.")
        counts[kind] += 1
    summary = {"rule": rule, "severity": alert["severity"], "event_counts": dict(counts)}
    allowed = RULE_OPTIONS[rule]
    schema = {"type": "object", "properties": {"next_step": {"type": "string", "enum": list(allowed)}},
              "required": ["next_step"], "additionalProperties": False}
    prompt = ("Escolha um próximo passo de revisão humana em JSON. "
              "Use somente um dos códigos permitidos para este alerta. "
              "Não confirme incidentes nem execute ações. Opções: "
              + json.dumps({k: LABELS[k] for k in allowed}, ensure_ascii=False)
              + ". Dados: " + json.dumps(summary, ensure_ascii=False))
    payload = json.dumps({"model": model, "prompt": prompt, "format": schema, "stream": False,
                          "keep_alive": 0, "options": {"temperature": 0, "num_ctx": 2048,
                                                       "num_predict": 64}}).encode()
    req = Request("http://127.0.0.1:11434/api/generate", data=payload,
                  headers={"Content-Type": "application/json"})
    try:
        with (opener or build_opener(ProxyHandler({}), NoRedirect())).open(req, timeout=300) as res:
            raw = res.read(65537)
        if len(raw) > 65536:
            raise ValueError("Resposta longa.")
        obj = json.loads(raw, object_pairs_hook=unique_object)
        if obj.get("done_reason") == "length" or obj.get("done") is False or "error" in obj:
            raise ValueError("Resposta incompleta ou com erro.")
        data = json.loads(obj["response"], object_pairs_hook=unique_object)
        if not isinstance(data, dict) or set(data) != {"next_step"} or not isinstance(data["next_step"], str):
            raise ValueError("Formato inválido.")
        choice = data["next_step"]
    except TimeoutError as exc:
        raise RuntimeError("O tempo limite da IA local foi atingido. A análise por regras continua disponível.") from exc
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise RuntimeError("IA local indisponível ou resposta inválida. A análise por regras continua disponível.") from exc
    # A schema is not a trust boundary: independently reject wrong-context choices.
    if choice not in allowed:
        raise RuntimeError("Sugestão da IA incompatível com o tipo de alerta. A orientação por regras foi mantida.")
    return {"mode": "generative-local", "model": model, "choice": choice, "suggestion": LABELS[choice],
            "notice": "Sugestão experimental; texto exibido de catálogo específico da regra, não gerado livremente. Nenhum registro alterado."}
