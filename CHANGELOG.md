# Histórico de versões

## 1.1 — Revisão contextual com IA local
- Catálogo restrito a duas orientações por tipo de alerta.
- Validação independente no servidor, inclusive para escolhas válidas em outra regra.
- Fallback explícito e sem alterações de estado; tratamento de resposta incompleta, JSON ambíguo e timeout.
- Regressão do caso observado no Windows (orientação de malware em alerta de autenticação).
- 13 testes adicionais; 71/71 testes aprovados em desenvolvimento, 20/20 cenários sintéticos.
- Identificação da versão no painel e documentação de validação.
- Motor de correlação, esquema SQLite, importação/exportação e interface de investigação preservados.

## 1.0 — Versão inicial
- Ingestão CSV, correlação temporal, evidências, dashboard, investigação com histórico e revisão local opcional.
- 58 testes automatizados e 20 cenários sintéticos aprovados.
