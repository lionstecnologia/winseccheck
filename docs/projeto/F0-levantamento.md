# F0 — Levantamento e linha de base

**Critério de pronto:** situação inicial registrada.

Linha de base em 22/12/2026:
- `main` em `66bcd15` (10/12/2026), sem proteção de branch, sem tags nem releases.
- PR #1 (versão 2.0.0: execução como SYSTEM, políticas de memória, instalador com hash) aberto.
- Nenhum teste automatizado; código nunca executado em Windows pela Lions após as mudanças.
- Distribuição: `irm .../main/install.ps1 | iex`, sem verificação de integridade.
