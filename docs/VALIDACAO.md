# Validação técnica — CyberShield AI 1.1

## Evidências da versão 1.0 no Windows do autor

Registros de execução e resultados informados pelo autor durante a validação:

| Verificação | Resultado |
|---|---|
| Carregar demonstração | 11 eventos, 4 alertas, 1 crítico ativo |
| Filtro de severidade crítica | 1 de 4 alertas |
| Alerta AUTH_SUCCESS_AFTER_FAILURES | 5 falhas e 1 sucesso; 6 evidências |
| Investigação | Aberto → Em análise → Resolvido; histórico preservado |
| Indicadores após resolução | 3 ativos, 0 críticos ativos, 1 resolvido |
| Exportação | CSV com 4 alertas e 9 colunas |
| Repetição da demonstração | 0 adicionados, 11 duplicados, 0 novos alertas |
| Reinício do servidor | Registros persistidos |
| Importação de exemplos novos | 6 novos eventos e 2 alertas; total 17 eventos, 6 alertas |
| Testes Python | 58/58, em 12,032 s |
| Avaliação sintética | 20/20 cenários |
| Ollama real, modelo qwen2.5:0.5b | Integração respondeu, mas escolheu orientação de malware em alerta de autenticação |

A última observação motivou a revisão 1.1. Não se deve interpretar uma resposta estruturada válida como prova de pertinência semântica.

## Evidências da versão 1.1 em desenvolvimento

- Linux, Python 3.12: 71/71 testes aprovados (58 anteriores e 13 novos).
- 20/20 cenários sintéticos com conjuntos de regras esperados; resultado em avaliacao_sintetica.json.
- JavaScript: sintaxe verificada com node --check (Node.js não é requisito do aplicativo).
- Os testes de IA reproduzem a resposta incompatível observada no Windows e verificam escolhas aceitas e rejeitadas em todas as regras, esquema JSON, minimização de dados, respostas truncadas ou inválidas, timeout e fallback HTTP.
- As duas respostas HTTP de revisão, a aceita e a rejeitada, preservam o registro integral (incluindo histórico, status e evidências).
- Os testes automatizados de Ollama são simulados. A execução no Windows e a revisão real do modelo foram registradas na seção abaixo. GitHub Actions deverá ser verificado após publicação.
- Não há medição de desempenho em produção, dados de ataques reais nem estimativa de acurácia da IA.

## Evidências da versão 1.1 no Windows do autor
- Inicialização e carga da demonstração: 11 eventos, 4 alertas, 4 ativos e 1 crítico.
- Revisão real com qwen2.5:0.5b para AUTH_SUCCESS_AFTER_FAILURES: “Confirmar a legitimidade da sessão bem-sucedida após as falhas e encaminhar para investigação.” A interface identificou a seleção de catálogo e informou que nenhum registro foi alterado.
- 71 testes individuais retornaram ok, em 13,587 s; o trecho enviado termina antes do resumo final OK. A suíte completa também terminou com OK em Linux.
- A avaliação sintética 20/20 foi executada em Linux na versão 1.1; a versão 1.0 também registrou 20/20 no Windows. O teste de benchmark da suíte 1.1 passou no Windows.
- O resultado real da IA é evidência de adequação nesse cenário, não medida de acurácia geral.

## Roteiro de revalidação Windows

1. Encerre o servidor anterior com Ctrl+C. Extraia a versão 1.1 em uma pasta nova.
2. INICIAR.bat → carregar exemplos → 11 eventos, 4 alertas, 4 ativos, 1 crítico.
3. Abra o Ollama e investigue o alerta crítico AUTH_SUCCESS_AFTER_FAILURES (#2) → 6 evidências.
4. Solicite revisão com Ollama. Uma resposta aceita deve sugerir revisão da autenticação ou confirmação da legitimidade da sessão. Se a IA retornar uma escolha incompatível ou falhar, deve aparecer “Somente regras” e a orientação determinística do alerta; nenhuma alteração automática é permitida.
5. Confirme que status e histórico permanecem intactos. Opcionalmente repita a revisão nos alertas de malware e de alteração de privilégios.
6. Abra TESTAR.bat → 71 testes, OK. Abra AVALIAR.bat → 20 cenários, 20 aprovados.
7. Se desejar repetir o fluxo completo: resolva o alerta com justificativa fictícia, importe samples/eventos_novos.csv, exporte os 6 alertas e repita a importação para conferir deduplicação.

A nova pasta inicia com banco vazio. A versão anterior e seu banco permanecem intactos. Não é necessário copiar dados para validar a correção. Caso queira preservar o histórico, com ambos os servidores desligados, copie a pasta data do projeto anterior para o novo; o esquema SQLite não mudou. Faça backup antes de qualquer cópia.

