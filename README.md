# CyberShield AI 1.1

**Laboratório de operações de segurança cibernética e investigação de incidentes — portfólio de Monir Sayjari.**

Aplicação local que ingere eventos normalizados em CSV, executa correlação determinística, cria alertas com evidências e acompanha a investigação. A revisão opcional usa um modelo de IA local para selecionar uma sugestão defensiva de um catálogo restrito. Nenhum ataque, escaneamento, bloqueio ou ação automática é executado.

## Início rápido

1. Extraia o ZIP. Abra a pasta `CyberShield_AI`.
2. No Windows, clique duas vezes em `INICIAR.bat`. Mantenha o terminal aberto.
3. Se necessário, abra http://127.0.0.1:8790 no navegador.
4. Clique em **Carregar exemplos**. Esperado: 11 eventos, 4 alertas, 1 crítico ativo.
5. Abra um alerta crítico em **Investigar**, confira suas evidências e solicite revisão com Ollama (opcional).
6. Selecione **Em análise**, informe a justificativa e salve. Depois, teste a resolução.
7. Importe `samples/eventos_novos.csv`: 6 novos eventos e 2 novos alertas. Repetir o mesmo arquivo não deve duplicá-los.
8. Exporte alertas em CSV e execute `TESTAR.bat` e `AVALIAR.bat`.

Alternativa: `python server.py` (Linux/macOS: `python3 server.py`). Use Python 3.11 ou 3.12. Não há dependências adicionais para o sistema; o Ollama é opcional. Não é necessário Node.js, Docker, Replit, conta de nuvem nem API paga.

## Arquitetura

```mermaid
flowchart LR
    A[CSV / demonstração] --> B[Validação e deduplicação]
    B --> C[(SQLite)]
    C --> D[Motor de correlação]
    D --> E[Alertas e evidências]
    E --> F[Painel de investigação]
    F --> G[Histórico manual]
    E --> H[Resumo estruturado sem identificadores]
    H --> I[Ollama local opcional]
    I --> J[Validação contextual e catálogo]
    J --> F
    H --> K[Orientação por regras em caso de falha]
    J --> K
    K --> F
```

## Regras demonstrativas

| Regra | Condição | Severidade demonstrativa |
|---|---|---|
| AUTH_BURST | 5 ou mais falhas no intervalo inclusivo de 10 minutos por IP, conta e ativo; limitação de nova emissão por episódio | Alta |
| AUTH_SUCCESS_AFTER_FAILURES | Login bem-sucedido precedido de pelo menos 5 falhas na mesma chave e janela | Crítica |
| MALWARE_SIGNAL | Evento normalizado de sinal de malware (informado por uma fonte fictícia) | Alta |
| PRIVILEGE_CHANGE | Evento normalizado de alteração de privilégios | Normal |

A mudança de privilégio não significa ataque confirmado. Login bem-sucedido reinicia a sequência de falhas daquela chave. As severidades são escolhas explícitas para este laboratório, não políticas universais. Eventos de acesso a arquivo e erro de serviço aparecem nos indicadores mas não geram alerta isolado nesta versão.

## Ingestão e dados

Cabeçalho CSV obrigatório: `timestamp,event_type,source_ip,account,asset,detail`. Horário ISO 8601 com fuso, armazenado em UTC (resolução de segundos). IP deve ser IPv4 ou IPv6. Contas e ativos são normalizados para minúsculas. UTF-8, máximo 512 KB e 1.000 linhas por importação; base limitada a 5.000 eventos. A importação é validada antes da gravação e revertida integralmente se ultrapassar a capacidade. A identidade dos eventos é o SHA-256 dos campos normalizados; registros idênticos no mesmo segundo colapsam. Não é um identificador universal de logs reais.

A correlação é recalculada sobre o conjunto armazenado em ordem de tempo. Alertas persistem por assinatura de regra e IDs de evidências; importar os mesmos registros não recria alertas. A chegada de logs antigos pode identificar novas combinações de evidências e gerar alertas sobrepostos. Não há atualização retroativa ou deleção de alertas.

## Revisão opcional com IA

Modelo pequeno `qwen2.5:0.5b`, já utilizado nos projetos anteriores. Abra o Ollama, confira `ollama list` e clique em Solicitar revisão com Ollama. Não é necessário baixar outro modelo se esse já estiver presente.

A aplicação usa o endpoint local de geração, contexto 2048, saída de até 64 tokens e timeout de 300 segundos. Apenas regra, severidade e contagens de tipos de eventos conhecidos são enviados (sem identificadores, IPs ou descrições brutas). A versão 1.1 utiliza um esquema JSON específico por regra e valida novamente a escolha no servidor:

| Regra | Escolhas permitidas (resumo) |
|---|---|
| AUTH_BURST | Revisar autenticação; verificar contexto das falhas |
| AUTH_SUCCESS_AFTER_FAILURES | Revisar autenticação; confirmar legitimidade da sessão |
| MALWARE_SIGNAL | Validar sinal de proteção; correlacionar registros de proteção |
| PRIVILEGE_CHANGE | Conferir autorização; revisar registro da mudança |

O modelo escolhe um próximo passo dentre duas opções aplicáveis; o texto exibido é fixo no catálogo. Uma escolha de outra regra, uma resposta inválida ou uma falha de comunicação aciona a orientação determinística, explicitamente identificada na interface. O modelo não executa ações, confirma incidentes, muda severidade ou modifica a investigação. Isso demonstra integração de IA local com saída estruturada, validação contextual e revisão humana; não demonstra um classificador independente, qualidade universal da IA ou ganho comprovado sobre regras.

A correção foi motivada por um teste real no Windows da versão 1.0, em que o modelo selecionou uma orientação de proteção contra malware para um alerta de autenticação. O caso foi reproduzido e coberto por teste automatizado na versão 1.1. Consulte [validação](docs/VALIDACAO.md).

## Testes e avaliação

```cmd
python -m unittest discover -s tests -v
python evaluate.py
```

71 testes aprovados no ambiente de desenvolvimento Linux/Python 3.12: os 58 casos originais e 13 casos adicionais de validação contextual, incluindo a reprodução do erro de autenticação, a verificação do catálogo de todas as regras, privacidade dos dados enviados, rejeição de respostas inválidas e fallback HTTP sem alteração do registro. O benchmark continua com 20/20 cenários sintéticos aprovados. Consulte [validação](docs/VALIDACAO.md) e [resultados](docs/avaliacao_sintetica.json).

A versão 1.0 foi validada pelo autor no Windows: 58/58 testes, 20/20 cenários, importação, deduplicação, evidências, histórico, persistência, exportação e comunicação com Ollama. Na versão 1.1, a execução no Windows registrou 71 testes individuais como aprovados em 13,587 s (a última linha do resumo não foi incluída no registro enviado). O Ollama real retornou uma orientação contextual correta para o alerta crítico de autenticação. Os testes automatizados de IA usam protocolo simulado; a avaliação real do modelo se restringe a esse cenário. A matriz GitHub Actions está configurada para Linux e Windows com Python 3.11/3.12 para execução após publicação.

Os cenários e regras foram concebidos em conjunto: não há avaliação externa, telemetria real, medição de taxa de falsos positivos em produção ou acurácia do modelo. Veja também o [histórico de versões](CHANGELOG.md).

## Segurança e limites

O servidor fica exclusivamente em loopback (127.0.0.1), sem autenticação multiusuário, criptografia de armazenamento, proteção de credenciais, isolamento de processos ou controle de acesso por função. Usa consultas SQL parametrizadas, validação de entrada, limite de tamanho, verificação de Host e origem, restrições CSP e proteção básica contra fórmulas na exportação CSV. Não exponha o servidor à internet. Use dados fictícios ou explicitamente autorizados, sem segredos ou dados pessoais. O SQLite fica em `data/`, excluído do Git. Não é SIEM de produção, IDS em tempo real, ferramenta forense ou substituto de investigação profissional. Não há integração com sistemas reais de segurança.

## Estrutura

- `engine.py`: validação, normalização, regras e correlação temporal.
- `store.py`: SQLite, ingestão atômica, deduplicação, histórico e exportação.
- `local_ai.py`: chamada estruturada e validação da seleção do modelo.
- `server.py`: servidor HTTP local, API, segurança básica.
- `static/`: interface HTML, CSS e JavaScript.
- `demo.py` e `samples/`: dados inteiramente fictícios.
- `evaluate.py`, `tests/`, `docs/`: avaliação, testes e documentação.

## Próximas evoluções

Conectores de logs autorizados, políticas configuráveis, correlação incremental, retenção, autorização por usuário, telemetria de desempenho, dataset externo e avaliações de detecção. Não implementadas nesta versão.
