# Firewall nas estações sem quebrar sistemas — design

Data: 2026-12-24 | Pedido: Lions Tecnologia | Abordagem escolhida pelo Claude a pedido da Lions ("veja o que for melhor"), com a exigência de que nada possa causar desastre.

## Intenção
Nos clientes da Lions o firewall do Windows está desligado nas estações (visto em DESKTOP-84G4JS1 e DESKTOP-7Q32UD0) porque, quando foi ligado, sistemas pararam: banco de dados acessado por outras máquinas, pastas compartilhadas (ex.: ProDoctor `licenca`/`update`), equipamentos clínicos que enviam exames pela rede (ex.: Tomey EM-3000 → Data Transfer na porta 80). Queremos ligar o firewall liberando só o que é usado, só para a rede interna, com volta garantida.

## Fatos levantados (24/12/2026)
- O que para é sempre **tráfego de entrada**. Saída continua liberada com o firewall ligado (Tactical, AnyDesk, navegador, OneDrive não são afetados), desde que a ação padrão de saída do perfil seja "Permitir".
- Estações que só *consomem* (abrem a pasta do servidor, acessam o banco) não precisam de regra de entrada.
- O servidor ProDoctor da Visionmed (Windows Server 2012 R2, PowerShell 5.1) já está com firewall ligado e regras `WinSecServer - …` (5432 e 445, só `LocalSubnet`), geradas pelo `WinSecServer.ps1`. O método funciona em produção.
- `WinSecServer.ps1` já tem o motor: portas em escuta + processo + serviços (`Get-PortasEscuta`), observação de conexões (`Watch-Conexoes`), regras existentes (`Get-RegrasFirewall`, `Find-RegraQueLibera`) e geração de regras só para a rede local (`Invoke-AnaliseFirewall`).
- A correção atual do WinSecCheck (`Corrigir`/`Completo`, item `Firewall`) liga os três perfis **sem criar liberações**. É o cenário de desastre.

## Objetivos
1. Descobrir, sem alterar nada, o que cada estação recebe da rede, acumulando vários dias.
2. Propor liberações só para o que é usado (ou é serviço essencial conhecido), só para a rede interna.
3. Ligar o firewall com: liberações criadas antes, registro de bloqueios, volta automática se ninguém confirmar e volta manual em um comando.
4. Tudo pelo Tactical, com o mesmo fluxo assinado.

## Não objetivos
- Windows Server nesta fase: o levantamento roda neles, mas a ativação recusa servidores (continuam pelo `WinSecServer.ps1`, já validado).
- Mudar o tipo de rede (Pública/Privada). As regras usam perfil `Any`; mudar a categoria ativaria outras regras do Windows sem necessidade.
- Regras de saída. Não mexer em `DefaultOutboundAction`.
- Software para equipamentos clínicos (o caminho USB do EM-3000 é tratado à parte, com o fabricante).

## Anti-objetivos (falha mesmo que "funcione")
- Ligar o firewall numa máquina sem antes criar as liberações aprovadas.
- Alterar, desativar ou apagar regras que não foram criadas pelo WinSecCheck.
- Liberar porta para "qualquer origem".
- Uma ativação com problema ficar ativa sem ninguém perceber até o dia seguinte.
- Quebrar o acesso do Tactical/Mesh/agentes.

## Abordagens
| | Como | Decisão |
| --- | --- | --- |
| A. Reaproveitar o `WinSecServer` como está nas estações | Gera script `.ps1` de regras para aplicar à mão | Descartada: aplicação manual, sem desfazer, fora do fluxo assinado |
| **B. Modos novos no WinSecCheck usando o motor do WinSecServer** | Levantamento acumulado → proposta revisada → ativação com volta automática | **Escolhida** |
| C. Só modelos por função | Regras fixas por papel | Usada como catálogo dentro do B; sozinha não descobre o desconhecido |

## Design

### Modos (repassados pelo carregador)
| Modo | Altera o sistema | O que faz |
| --- | --- | --- |
| `-Modo Firewall` | Não | Uma amostra: portas em escuta (processo, caminho, serviço), conexões de entrada estabelecidas (IP de origem, porta), compartilhamentos e sessões SMB. Acumula em `levantamento-firewall.json` na pasta protegida. Mostra a proposta atual. |
| `-Modo FirewallAtivar -Forcar` | Sim | Cria as liberações da proposta, liga o firewall com registro de bloqueios e agenda a volta automática. |
| `-Modo FirewallConfirmar -Forcar` | Sim | Cancela a volta automática (o técnico confirmou que tudo funciona). |
| `-Modo Desfazer -Forcar` | Sim | Remove só as regras do grupo `WinSecCheck`, devolve o estado anterior dos perfis e cancela a volta automática. |

### Levantamento
- Roda pelo Tactical como tarefa agendada (Automation Manager), a cada 1 hora em horário comercial, por pelo menos 5 dias úteis. Cada execução dura menos de 1 minuto: faz `-AmostrasFirewall` leituras (padrão 6, a cada 10 s).
- Ignora portas de sistema do Windows (mesma regra do `WinSecServer`: processos de sistema em portas dinâmicas e 135/5040/5357/7680) e endereços de loopback.
- Guarda por porta: processo, caminho do executável, serviços, IPs de origem vistos, número de amostras com uso, primeira e última vez.
- `levantamento-firewall.json` fica em `%ProgramData%\WinSecCheck` (só Administradores/SYSTEM, `Protect-Pasta`), com dono conferido como os arquivos de desfazer.

### Proposta (regra de decisão)
Uma porta entra na proposta se:
1. teve conexão de entrada observada de outra máquina; **ou**
2. está no catálogo de serviços essenciais e está em escuta: compartilhamento de arquivos 445 (se houver pasta compartilhada que não seja administrativa `$`), bancos 1433, 1521, 3050, 3306, 5432, 27017.

Cada liberação é: entrada, TCP, a porta, **o programa** (caminho do executável, quando não for `System`), origem = **as sub-redes da empresa registradas no levantamento** (CIDR de cada placa de rede, ex.: `192.168.2.0/24`) + IPs privados observados fora delas, perfil `Any`, grupo `WinSecCheck`, nome `WinSecCheck - <descrição> - TCP <porta>`.
Não usar a palavra-chave `LocalSubnet`: num notebook levado para outra rede (casa, Wi-Fi de café) ela liberaria a rede de lá.

Itens do catálogo além das portas:
- **Ping (ICMPv4 eco)** das sub-redes da empresa: sempre. Alguns sistemas testam com ping antes de conectar.
- **Impressora compartilhada** (`Get-Printer` com `Shared`): além da 445, liberar `RPCEPMap` (135) e `RPC` dinâmico só para `spoolsv.exe`. Sem isso, imprimir de outra máquina para quando o firewall liga.
- **UDP**: não dá para observar "conexões" UDP. Portas UDP em escuta de programas que não são do Windows aparecem no relatório como "verificar"; não entram na proposta automaticamente.
Origens públicas (fora de 10/8, 172.16/12, 192.168/16) nunca entram: aparecem no relatório como alerta.
Portas em escuta sem uso e fora do catálogo ficam listadas como "não liberada", com o motivo.

### Ativação (`FirewallAtivar`) — ordem fixa, cada passo verificado
1. Recusa (sai com 1, nada alterado) se: Windows Server; levantamento com menos de 5 dias distintos (exceto `-AceitarLevantamentoCurto`); alguma liberação proposta de origem pública; perfil com saída padrão "Bloquear"; firewall controlado por GPO de domínio (política em `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall`); outro produto de firewall registrado na Central de Segurança; já existe ativação do WinSecCheck não desfeita (use `Desfazer` antes).
   Não exige ponto de restauração: o estado é salvo pelo próprio desfazer e há volta automática.
2. Salva o estado atual (perfis ligados/desligados, registro de bloqueios) no desfazer.
3. Cria as liberações e confere cada uma lendo de volta. Falhou uma → remove as criadas, não liga o firewall, sai com 1.
4. Agenda a **volta automática**: tarefa do Windows `WinSecCheck-VoltaFirewall`, como SYSTEM, em `-MinutosVolta` (padrão 120), que devolve os perfis ao estado salvo. A ação é um comando fixo, sem arquivo externo. "Executar assim que possível" ligado: se a máquina estiver desligada na hora, a volta acontece no próximo boot.
5. Liga o registro de bloqueios (`LogBlocked`) e então os perfis.
6. Confere: perfis ligados, liberações presentes, tarefa agendada. Falhou → desfaz tudo e sai com 1.
7. Mostra: o que foi liberado, quando a volta automática acontece e o comando para confirmar.

O técnico testa com os usuários. Tudo certo → `FirewallConfirmar`. Algo parou → `Desfazer` na hora, ou espera a volta automática, e usa o registro de bloqueios (`pfirewall.log`) para ver o que faltou.

### Corrigir/Completo
O item `Firewall` deixa de ligar perfis diretamente. Passa a informar: "use o levantamento e o FirewallAtivar". Nunca mais liga sem liberações.

### Tactical
Runbook em `docs/tactical.md`: tarefa de levantamento, leitura da proposta, ativação numa máquina por vez (primeiro as que não recebem nada, depois as que fazem papel de servidor), confirmação.

Depois da volta automática, `Desfazer` continua funcionando (remove as regras do grupo e a tarefa, se ainda existirem) e uma nova ativação é permitida.

## Restrições
- Windows PowerShell 5.1; cmdlets `NetSecurity`/`NetTCPIP` disponíveis desde Windows 8/2012.
- Mesmo fluxo do projeto: testes Pester no CI, PR, release assinada.
- No CI (Windows Server do GitHub) é possível testar de verdade: criar/remover regras, ligar/desligar perfis, criar/remover a tarefa — com limpeza garantida no teste.

## Decisões deixadas ao executor
- Formato interno do JSON do levantamento.
- Texto exato das mensagens.
- Reaproveitar o código do `WinSecServer` copiando as funções para o WinSecCheck (os dois scripts são independentes e assinados separadamente). Decisão técnica do executor.
