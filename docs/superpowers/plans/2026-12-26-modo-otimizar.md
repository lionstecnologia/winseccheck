# Modo Otimizar — plano

**Spec:** docs/superpowers/specs/2026-12-26-modo-otimizar-design.md
**Restrições:** PS 5.1, ASCII/LF, SYSTEM sem usuário, regras 1-7 do CLAUDE.md, CI verde por PR.

## Tarefa 1 — Medição em repouso
- Testes: `Get-ConsumoServicos` separa svchost por serviço (CIM mockado); `Get-ConsumoAgentes`
  soma só os agentes da lista; `Test-Desempenho` mostra "Servicos que mais consomem" e "Agentes de
  suporte"; `$Config.SegundosMedicao` = 180; `Save-MedicaoRepouso`/comparação na Auditoria.
- Código: `Get-MedicaoDesempenho` devolve também `PorPid`; funções novas; `Protect-Pasta` inclui
  `medicao-repouso.json`.

## Tarefa 2 — Otimizações novas
- Testes: as duas políticas novas em `$PoliticasMemoria`; `Microsoft.Copilot` em `$BloatwareAppx`;
  `ServicosFundo` nunca toca serviços protegidos; SysMain só com HDD; Desfazer restaura serviço
  (tipo e estado) e reativa tarefa; integração real no runner com um serviço de teste inofensivo.
- Código: `$ServicosFundo`, `$TarefasFundo`, `Set-ServicosFundo`, detecção em `Test-Desempenho`,
  id `ServicosFundo` em `$IdsDesempenho`, tipos de Desfazer novos.

## Tarefa 3 — Modo Otimizar
- Testes: `Otimizar` no ValidateSet; como SYSTEM sem `-Forcar` não altera nada; ordem
  medir → ponto de restauração → correções → remover apps → reavaliar 10 s; grava medição.
- Código: `Invoke-Otimizar`, bloco principal, menu não muda.

## Tarefa 4 — Documentação e versão
- Runbook: 3 cadastros prontos (argumentos e timeout 1800 s); CLAUDE.md regra 4 com a exceção;
  registro; `$Versao = '2.2.0'`; testes de documentação.

## Review Focus
1. Medição de 180 s estourar o tempo do Tactical (timeout do cadastro).
2. Desfazer de serviço já desativado antes (não pode ligar o que estava desligado).
3. Tarefa de telemetria inexistente nesta versão do Windows (não pode falhar).
4. SysMain em SSD (não mexer).
5. Execução repetida do Otimizar (Desfazer volta ao original — 2.1.1).
