# WinSecCheck no Tactical RMM — runbook

O Tactical executa o **carregador** (`WinSecCheck-Tactical.ps1`). Ele baixa o WinSecCheck de uma release do GitHub, confere a assinatura da Lions e só então executa. Atualizações não exigem reenviar nada ao Tactical.

## Cadastro (uma vez)
1. Baixe `WinSecCheck-Tactical.ps1` da **release** mais recente (Assets) — é a cópia assinada. Não use o arquivo da pasta `tactical/` do código-fonte.
2. Tactical > Settings > Scripts Manager > New > Upload Script.
   - Type: PowerShell · Nome: `WinSecCheck (carregador)` · Categoria: Lions
   - Default Timeout: 1800 · Script Arguments: `-Modo Auditoria`
3. Só recadastre quando a Lions trocar o carregador (ex.: novo certificado).

### Script único `WinSecCheck` (o padrão só lê)
**Use "Save results to Agent Notes" e feche a janela.** O Diagnóstico leva de 6 a 8 min e o Otimizar até 20 min; a janela "Wait for Output" do Tactical desiste de esperar e fica girando, mas o resultado chega em History > Output e em Notes.

Um único cadastro do `WinSecCheck-Tactical.ps1`, com nome `WinSecCheck`, Default Args `-Modo Auditoria` e Default Timeout 3600. O padrão é o Diagnóstico, que só lê: um clique por engano não muda nada. Em Run Script, troque só o modo:

| Para | Argumentos na janela do Run Script |
| --- | --- |
| Diagnóstico | deixe `-Modo Auditoria` e clique em Run |
| Otimizar | apague `-Modo Auditoria`, digite `-Modo Otimizar` (Enter) e `-Forcar` (Enter) |
| Desfazer | apague `-Modo Auditoria`, digite `-Modo Desfazer` (Enter) e `-Forcar` (Enter) |

- Sem `-Versao`, o carregador baixa sempre a última versão **estável**. Para pilotar uma versão nova, acrescente `-Versao vX.Y.Z` só naquela execução; depois de promovida, ela passa a ser a estável sozinha.
- Duas execuções ao mesmo tempo: a segunda termina na hora com código `3`, sem alterar nada.
- Se a primeira linha disser "copia local", o GitHub não respondeu e a máquina rodou a última cópia assinada que já tinha (pode ser uma versão anterior). Verifique a internet da máquina e rode de novo.
- **Apps removidos pelo Otimizar não voltam com o Desfazer** (reinstalar pela Microsoft Store). A lista de apps protegidos (Store, Calculadora, Fotos, Bloco de Notas, Teams, Outlook, Office…) nunca é removida.
- Rode o Otimizar fora do expediente, com o usuário avisado, e reinicie depois. No dia seguinte, rode o Diagnóstico para comparar o consumo em repouso.
- O Otimizar nunca desliga Defender, Windows Update, firewall, indexação de pesquisa nem os agentes de suporte (Tactical, MeshCentral, Wazuh, GLPI). A linha "Agentes de suporte" mostra quanto eles consomem; remover um agente repetido é decisão da Lions.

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
| **Otimizar tudo (um clique)** | `-Modo Otimizar -Forcar` |
| Otimizar só os ajustes reversíveis (sem remover apps) | `-Modo Desempenho -Forcar` |
| Desfazer as otimizações (todas as pendentes, até o estado original) | `-Modo Desfazer -Forcar` |
| Segurança e desempenho completos (instala atualizações) | `-Modo Completo -Forcar` |
| Firewall: levantamento, ativação, confirmação | `-Modo Firewall` · `-Modo FirewallAtivar -Forcar` · `-Modo FirewallConfirmar -Forcar` (ver seção abaixo) |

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
`0` concluído · `1` erro, ou carregador recusou/não obteve o script (nada executado) · `2` menu pedido sem usuário · `3` já havia outra execução do WinSecCheck em andamento na máquina (esta terminou sem alterar nada; veja a outra no History).
Mensagens e causas: skill `winseccheck-diagnostico`.

## Ligar o firewall das estações sem quebrar nada
Vale só para estações (Windows 10/11). Em Windows Server o WinSecCheck recusa; use o `WinSecServer.ps1`.

1. **Levantamento (5 dias úteis, só leitura).** No Automation Manager, crie uma tarefa para as estações do cliente, de hora em hora, com os argumentos `-Modo Firewall`. Cada execução observa as conexões de entrada por cerca de 1 minuto (`-AmostrasFirewall 6`) e acumula tudo em `C:\ProgramData\WinSecCheck\levantamento-firewall.json`. Nada é alterado.
2. **Ler a proposta.** Rode `-Modo Firewall` em uma estação e leia, no relatório, as linhas "Liberar", "Nao liberar" e "Verificar". Cada liberação vale só para a rede da empresa, nunca para a internet. "Verificar" (UDP e casos fora do padrão) é decisão do técnico.
3. **Ativar uma máquina por vez**, com o usuário presente e começando pelas estações que não recebem nada: `-Modo FirewallAtivar -Forcar`. O script recusa e não muda nada quando: há menos de 5 dias de levantamento (para laboratório: `-AceitarLevantamentoCurto`), o firewall é controlado por GPO, existe outro firewall (ESET, Kaspersky...), algum perfil bloqueia saída ou já existe uma ativação não desfeita.
4. **Rede de segurança.** A ativação cria a tarefa agendada `WinSecCheck-VoltaFirewall` (SYSTEM). Em 120 minutos (`-MinutosVolta`, de 30 a 480), se ninguém confirmar, ela devolve cada perfil ao estado anterior. Ela também roda depois de um reinício, se a máquina estava desligada na hora marcada.
5. **Testar com os usuários**: sistemas, pastas compartilhadas, impressoras, acesso remoto. Bloqueios ficam registrados em `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` (procure `DROP` com a porta de destino).
6. **Decidir:**
   - Funcionou: `-Modo FirewallConfirmar -Forcar` (cancela a volta automática; o firewall fica ligado).
   - Algo parou: `-Modo Desfazer -Forcar` (remove só as regras `WinSecCheck - ...`, devolve os perfis como estavam e cancela a volta). Regras do cliente não são tocadas.
7. Só depois de uma máquina confirmada, passe para as próximas do mesmo perfil.

## Rede
Os agentes precisam acessar `github.com`, `api.github.com` (canal piloto), `objects.githubusercontent.com` e `release-assets.githubusercontent.com` (download dos arquivos da release). Sem acesso, o carregador usa a última cópia já verificada; na primeira execução, sem acesso, ele não executa nada.
