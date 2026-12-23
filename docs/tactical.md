# WinSecCheck no Tactical RMM — runbook

O Tactical executa o **carregador** (`WinSecCheck-Tactical.ps1`). Ele baixa o WinSecCheck de uma release do GitHub, confere a assinatura da Lions e só então executa. Atualizações não exigem reenviar nada ao Tactical.

## Cadastro (uma vez)
1. Baixe `WinSecCheck-Tactical.ps1` da **release** mais recente (Assets) — é a cópia assinada. Não use o arquivo da pasta `tactical/` do código-fonte.
2. Tactical > Settings > Scripts Manager > New > Upload Script.
   - Type: PowerShell · Nome: `WinSecCheck (carregador)` · Categoria: Lions
   - Default Timeout: 1800 · Script Arguments: `-Modo Auditoria`
3. Só recadastre quando a Lions trocar o carregador (ex.: novo certificado).

## Argumentos
Do carregador:
| Argumento | Efeito |
| --- | --- |
| `-Canal estavel` (padrão) | Última versão estável |
| `-Canal piloto` | Versão mais nova, inclusive pre-release (anéis de teste) |
| `-Versao v2.0.0` | Versão fixa; use para voltar uma versão |
| `-PermitirSemAssinatura` | **Somente laboratório.** Executa sem conferir assinatura. Nunca em cliente |

Do WinSecCheck (repassados):
| Para quê | Argumentos |
| --- | --- |
| Diagnóstico, sem alterar nada | `-Modo Auditoria` |
| Otimizar desempenho | `-Modo Desempenho -Forcar` |
| Desfazer a última otimização | `-Modo Desfazer -Forcar` |
| Segurança e desempenho completos (instala atualizações) | `-Modo Completo -Forcar` |

Sem `-Forcar`, como SYSTEM, nada que exija confirmação é alterado.

## Executar
- Um equipamento: botão direito no agente > Run Script > saída **Save as Note** (anexar ao chamado do GLPI). Deixe o usuário logado para os ajustes por usuário.
- Vários: Tools > Bulk Script, filtrando só estações de trabalho.
- Relatório e log: `C:\ProgramData\WinSecCheck` (acesso só para Administradores).

## Anéis para cada versão nova
| Anel | Onde | Argumentos | Tempo |
| --- | --- | --- | --- |
| 1 | VM de laboratório | `-Versao vX.Y.Z ...` | Até passar Auditoria, Desempenho e Desfazer |
| 2 | Máquinas da Lions | `-Canal piloto ...` | 1 semana |
| 3 | Clientes piloto | `-Canal piloto ...` | 1 semana sem chamado relacionado |
| 4 | Todos | `-Canal estavel ...` (após promover a release) | — |

## Voltar versão
- Pontual: trocar para `-Versao <versão anterior>`.
- Geral: a Lions marca a release ruim como pre-release de novo; o canal estável volta à anterior.

## Códigos de saída
`0` concluído · `1` erro, ou carregador recusou/não obteve o script (nada executado) · `2` menu pedido sem usuário.
Mensagens e causas: skill `winseccheck-diagnostico`.

## Rede
Os agentes precisam acessar `github.com`, `api.github.com` (canal piloto), `objects.githubusercontent.com` e `release-assets.githubusercontent.com` (download dos arquivos da release). Sem acesso, o carregador usa a última cópia já verificada; na primeira execução, sem acesso, ele não executa nada.
