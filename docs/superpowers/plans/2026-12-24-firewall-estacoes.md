# Firewall nas estacoes - plano de implementacao

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ligar o firewall do Windows nas estacoes liberando so o que e usado, so para a rede da empresa, com volta automatica e manual.

**Architecture:** Novos modos no `WinSecCheck.ps1` (`Firewall`, `FirewallAtivar`, `FirewallConfirmar`) com funcoes puras de decisao (testaveis com dados sinteticos) separadas das funcoes que tocam o sistema (testadas de verdade no runner Windows do CI). Estado e desfazer na pasta protegida, como o resto do projeto.

**Tech Stack:** Windows PowerShell 5.1, modulos NetSecurity/NetTCPIP/ScheduledTasks/SmbShare/PrintManagement, Pester 5.6.1.

**Spec:** `docs/superpowers/specs/2026-12-24-firewall-estacoes-design.md`

## Global Constraints

- Regras criadas: grupo `WinSecCheck`, nome `WinSecCheck - <descricao> - TCP <porta>`, Direction Inbound, Action Allow, Profile Any.
- Origem: CIDRs das redes da empresa registradas no levantamento + IPs privados observados; nunca `Any`, nunca `LocalSubnet`, nunca IP publico.
- Catalogo: 445 (se houver compartilhamento nao administrativo), 1433, 1521, 3050, 3306, 5432, 27017, ping ICMPv4 eco, impressora compartilhada (RPCEPMap + RPC para `spoolsv.exe`).
- Portas de sistema ignoradas: processo do Windows em porta >= 49152 ou 135/5040/5357/7680 (mesma lista `$ProcessosSistema` do WinSecServer).
- Ativacao: minimo 5 dias distintos de levantamento; volta automatica `WinSecCheck-VoltaFirewall`, padrao 120 min, StartWhenAvailable.
- Nunca alterar regra fora do grupo `WinSecCheck`; nunca alterar `DefaultOutboundAction` nem a categoria de rede.
- `.ps1` em ASCII/LF; testes Pester no CI (nao ha PowerShell local).

## Review Focus

1. Maquina desligada na hora da volta: a volta roda no proximo boot. (Task 3: tarefa com `StartWhenAvailable`)
2. `Desfazer` depois que a volta automatica ja rodou: nao falha, remove as regras. (Task 3)
3. Segunda ativacao sem desfazer a primeira: recusada, nada alterado. (Task 3)
4. `levantamento-firewall.json` corrompido: aviso e recomeco, sem derrubar a auditoria. (Task 2)
5. Placa com APIPA (169.254) ou so IPv6: nao vira "rede da empresa". (Task 2)

---

### Task 1: Corrigir/Completo nao ligam mais o firewall

**Files:** Modify `WinSecCheck.ps1` (item `^Firewall$` de `Invoke-Correcao`); Test `tests/Firewall.Tests.ps1`

- [ ] **Step 1: Teste** `Invoke-Correcao 'Firewall'` com `Mock Set-NetFirewallProfile` -> `Should -Invoke Set-NetFirewallProfile -Times 0`; e `Add-Acao` registra texto contendo `FirewallAtivar`.
- [ ] **Step 2: CI vermelho.**
- [ ] **Step 3:** trocar a acao por `Add-Acao 'Firewall' 'Nao ligado automaticamente: use -Modo Firewall (levantamento) e depois -Modo FirewallAtivar -Forcar'`; no `Test-Firewall`, o texto do resultado critico cita o mesmo caminho.
- [ ] **Step 4: CI verde. Commit.**

### Task 2: Levantamento e proposta (somente leitura)

**Files:** Modify `WinSecCheck.ps1`; Test `tests/Firewall.Tests.ps1`

**Interfaces (produz):**
- `Test-IpPrivado([string]$Ip) -> bool` (10/8, 172.16/12, 192.168/16).
- `Get-RedesEmpresa -> [pscustomobject[]]` `{ Cidr='192.168.2.0/24'; Rede; Prefixo }` de placas `Up` com IPv4 privado; ignora 169.254/16 e loopback.
- `Test-IpNaRede([string]$Ip, [string]$Cidr) -> bool`.
- `Get-AmostraFirewall -> [pscustomobject]` `{ Data='yyyy-MM-dd'; Redes=@(Cidr); Escuta=@({Porta;Processo;Caminho;Servicos;Sistema}); Entradas=@({Porta;Origem}); UdpTerceiros=@({Porta;Processo}); Compartilhamentos=@(nome); ImpressoraCompartilhada=bool }`.
- `Read-LevantamentoFirewall([string]$Caminho) -> hashtable` (vazio se nao existe; se JSON invalido: aviso, renomeia para `.corrompido`, devolve vazio).
- `Merge-LevantamentoFirewall($Levantamento, $Amostra) -> hashtable` com `Dias` (datas distintas), `Redes`, `Portas[porta] = {Processo;Caminho;Servicos;Sistema;Origens[];AmostrasComUso;Primeira;Ultima}`, `UdpTerceiros`, `Compartilhamentos`, `ImpressoraCompartilhada`.
- `Save-LevantamentoFirewall($Levantamento, [string]$Caminho)` -> grava e chama `Set-DonoAdministradores`.
- `Get-PropostaFirewall($Levantamento) -> [pscustomobject]` `{ Regras=@({Nome;Tipo('Porta'|'Ping'|'RPCEPMap'|'RPC');Porta;Programa;Origens[];Motivo}); NaoLiberadas=@({Porta;Processo;Motivo}); Alertas=@(texto) }`.
- `Protect-Pasta` passa a proteger tambem `levantamento-firewall.json`.

- [ ] **Step 1: Testes com dados sinteticos** (`Get-PropostaFirewall`):
  - porta 9000 com origem observada `192.168.2.20` -> regra `Porta` 9000, programa do levantamento, origens = redes + nada extra (IP ja dentro da rede).
  - 5432 em escuta sem uso -> regra (motivo "banco de dados").
  - 8080 em escuta sem uso -> em `NaoLiberadas`.
  - origem `8.8.8.8` na porta 9000 -> nao aparece em `Origens`; `Alertas` cita `8.8.8.8`.
  - origem `10.5.0.9` fora das redes -> incluida em `Origens`.
  - compartilhamentos so `C$`,`ADMIN$` -> sem regra 445; com `prodoctor` -> regra 445 sem programa.
  - `ImpressoraCompartilhada` -> regras `RPCEPMap` e `RPC` com programa `...\spoolsv.exe`.
  - sempre uma regra `Ping`.
  - porta `Sistema=$true` -> ignorada (nem regra nem `NaoLiberadas`).
  - `UdpTerceiros` -> `Alertas` com "verificar".
  - Review Focus 5: `Get-RedesEmpresa` com mock de `Get-NetIPAddress` devolvendo `169.254.3.4/16` e `192.168.2.7/24` -> so `192.168.2.0/24`.
  - Review Focus 4: `Read-LevantamentoFirewall` em arquivo com `{quebrado` -> devolve vazio, cria `.corrompido`, nao lanca.
  - `Merge` de duas amostras de dias diferentes -> `Dias.Count` 2, origens unidas sem repeticao.
- [ ] **Step 2: Teste de integracao:** `-Modo Firewall` em processo separado -> codigo 0, `levantamento-firewall.json` criado, contagem de regras de firewall e estado dos perfis iguais antes e depois.
- [ ] **Step 3: CI vermelho. Implementar** (copiar e adaptar `Get-PortasEscuta`/`$ProcessosSistema` do `WinSecServer.ps1`; amostras: `-AmostrasFirewall` padrao 6, intervalo 10 s; `Get-SmbShare`, `Get-SmbSession`, `Get-Printer` com `-ErrorAction SilentlyContinue`).
- [ ] **Step 4:** modo `Firewall` no `ValidateSet` e no bloco principal: amostra, junta, salva, mostra a proposta (regras, nao liberadas, alertas, dias acumulados) e grava no relatorio.
- [ ] **Step 5: CI verde. Commit.**

### Task 3: Ativacao, confirmacao, volta e desfazer

**Files:** Modify `WinSecCheck.ps1`; Test `tests/Firewall.Tests.ps1`

**Interfaces:**
- Consome: `Read-LevantamentoFirewall`, `Get-PropostaFirewall`, `Set-RegValorComBackup`/`$script:Desfazer`/`Save-Desfazer`.
- Produz:
  - `Get-MotivosRecusaFirewall($Levantamento, $Proposta) -> [string[]]` (vazio = pode ativar). Le `$script:TipoProduto` (1 = estacao; definido no inicio a partir de `Win32_OperatingSystem.ProductType`) para permitir teste no runner.
  - `New-RegrasWinSecCheck($Proposta) -> [string[]]` nomes criados; em falha remove os ja criados e lanca.
  - `Register-VoltaFirewall([int]$Minutos, [hashtable]$EstadoPerfis)` -> tarefa `WinSecCheck-VoltaFirewall` (SYSTEM, gatilho unico, StartWhenAvailable, acao `powershell.exe -NoProfile -Command "Set-NetFirewallProfile -Profile X -Enabled False; ..."` so para os perfis que estavam desligados).
  - `Invoke-FirewallAtivar -> int` (0/1), `Invoke-FirewallConfirmar -> int`.
  - Itens de desfazer novos: `@{ Tipo='FirewallRegra'; Nome }`, `@{ Tipo='FirewallPerfil'; Perfil; Enabled; LogBlocked }`, `@{ Tipo='FirewallTarefa'; Nome }`; `Undo-Otimizacoes` trata os tres sem falhar quando o objeto ja nao existe.
  - Marca de ativacao: `firewall-ativado.json` na pasta protegida (removido pelo desfazer).

- [ ] **Step 1: Testes de recusa** (`Get-MotivosRecusaFirewall`, dados sinteticos e mocks): servidor (`TipoProduto=3`); 4 dias; GPO (`Mock Test-Path` da chave de politica -> `$true`); outro produto (`Mock Get-FirewallTerceiro { 'ESET' }`); saida bloqueada (`Mock Get-NetFirewallProfile` com `DefaultOutboundAction Block`); marca de ativacao existente (Review Focus 3). Caso valido -> lista vazia.
- [ ] **Step 2: Teste de falha no meio:** `Mock New-NetFirewallRule` que falha na 2a chamada -> nenhuma regra `WinSecCheck` sobra, perfis inalterados, codigo 1.
- [ ] **Step 3: Teste real no runner** (perfis colocados desligados no `BeforeAll`, estado original restaurado no `AfterAll`, regras do grupo removidas): levantamento sintetico de 5 dias com porta 9000 -> `Invoke-FirewallAtivar` = 0; regras do grupo existem com `RemoteAddress` = CIDR e nunca `Any`; perfis ligados; `LogBlocked` True; tarefa existe, `StartWhenAvailable` True (Review Focus 1), gatilho entre 115 e 125 min a frente.
- [ ] **Step 4: Teste real da volta:** `Start-ScheduledTask` e esperar -> perfis voltam a desligados; em seguida `Undo-Otimizacoes -Forcar` -> nao lanca, regras removidas, tarefa ausente (Review Focus 2).
- [ ] **Step 5: Teste real de confirmacao:** ativar, `Invoke-FirewallConfirmar` -> tarefa removida, firewall continua ligado; desfazer -> perfis e regras voltam ao estado anterior.
- [ ] **Step 6: CI vermelho, implementar, CI verde. Commit.**

### Task 4: Fiacao, documentacao e versao

**Files:** Modify `WinSecCheck.ps1`, `docs/tactical.md`, `docs/projeto/registro.md`, `README.md`; Test `tests/Documentacao.Tests.ps1`

- [ ] **Step 1: Testes:** `docs/tactical.md` cita `-Modo Firewall`, `FirewallAtivar`, `FirewallConfirmar`, `WinSecCheck-VoltaFirewall`; o `ValidateSet` de `-Modo` contem os tres modos.
- [ ] **Step 2:** modos `FirewallAtivar`/`FirewallConfirmar` no bloco principal (exigem `-Forcar` quando como SYSTEM; sem ele, so explicam), parametros `-MinutosVolta` (30-480, padrao 120), `-AmostrasFirewall` (1-30, padrao 6), `-AceitarLevantamentoCurto`.
- [ ] **Step 3:** runbook no `docs/tactical.md`: tarefa agendada de levantamento (Automation Manager, de hora em hora, 5 dias uteis), leitura da proposta, ativacao uma maquina por vez (primeiro estacoes que nao recebem nada), teste com usuarios, confirmacao ou desfazer, leitura do `pfirewall.log`.
- [ ] **Step 4:** `$Versao` = `2.1.0` (depois do merge do PR #4; se ainda nao houver merge, rebase antes). Registro do projeto.
- [ ] **Step 5: CI verde. PR para `main`.**
