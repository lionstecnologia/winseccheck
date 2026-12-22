---
name: winseccheck-publicacao
description: "Use para publicar nova versão do WinSecCheck para os clientes — \"publicar versão\", \"criar release\", \"promover para estável\", \"voltar versão no Tactical\". Tag, assinatura com aprovação, anéis e reversão."
---

# Publicação de versão — LIONS

Cada passo com efeito fora do PR exige autorização explícita da Lions, pedida na hora.

## Pré-requisitos
- PRs da versão com merge na `main` e `ci` verde no commit da `main`.
- `$Versao` no `WinSecCheck.ps1` = versão a publicar (sem o `v`).
- `$ImpressaoDigitalLions` preenchida no carregador e no instalador.

## Publicar
1. Pedir autorização e criar a tag `vX.Y.Z` no commit da `main`.
2. O workflow `release` roda os testes e para no ambiente `assinatura`. A Lions aprova no GitHub (Actions > release > Review deployments).
3. Conferir a release: pre-release, 4 scripts + `SHA256SUMS.txt`.

## Anéis (ver `docs/tactical.md`)
1. Laboratório: `-Versao vX.Y.Z -Modo Auditoria`, depois `-Modo Desempenho -Forcar`, depois `-Modo Desfazer -Forcar`.
2. Máquinas da Lions: `-Canal piloto`. Uma semana.
3. Clientes piloto: `-Canal piloto`. Uma semana sem chamado relacionado.
4. Pedir autorização e desmarcar "pre-release" no GitHub: todos com `-Canal estavel` passam a usar a versão.

## Voltar versão
- Pontual: no Tactical, `-Versao vX.Y.(Z-1)`.
- Geral: marcar a release ruim como pre-release de novo (com autorização) — o canal estável volta à anterior.

## Registro
`docs/projeto/registro.md`: versão, data, aprovador da assinatura, datas de cada anel, problemas.
