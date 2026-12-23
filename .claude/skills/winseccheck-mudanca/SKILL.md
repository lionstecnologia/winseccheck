---
name: winseccheck-mudanca
description: "Use ao alterar o WinSecCheck, o carregador do Tactical ou o instalador — \"adicionar verificação\", \"corrigir bug no WinSecCheck\", \"mudar lista de bloatware\", \"nova otimização\". Teste primeiro, PR, CI verde e revisão de segurança."
---

# Mudança no WinSecCheck — LIONS

Leia o `CLAUDE.md` do repositório antes. Um passo por vez.

## Antes
1. Entender o pedido e quem pediu. Mudança que toca segurança (assinatura, pastas, listas protegidas, execução como SYSTEM): confirmar com a Lions antes de começar.
2. Branch a partir da `main` atualizada: `mudanca/<resumo-curto>`.
3. Escrever no PR como desfazer: em geral, reverter o commit e publicar nova versão.

## Durante
- Teste Pester primeiro, em `tests/`. Enviar e ver o check `ci` falhar pelo motivo certo.
- Implementar o mínimo para passar. Enviar e ver `ci` verde.
- Nova otimização: precisa entrar em `Set-RegValorComBackup` (ou registro equivalente) para o `-Modo Desfazer`, funcionar como SYSTEM sem usuário logado e respeitar `$InicializacaoEssencial` e `$AppxProtegidos`.
- Nunca: desligar Defender/Windows Update/firewall, afrouxar `Protect-Pasta`, executar arquivo sem `Test-AssinaturaLions`, gravar segredo.
- `.ps1` só ASCII. Subir `$Versao` no `WinSecCheck.ps1` quando o comportamento mudar.

## Revisão (antes de pedir merge)
1. Reler o diff como revisor de segurança: algum caminho novo executa código não assinado ou grava em pasta de usuário comum? Algum dado sensível vai para log ou relatório?
2. Reler como revisor de impacto: reversível? Como SYSTEM sem usuário? Em Windows Server?
3. PR com: o que mudou, por quê, como testar, como desfazer.

## Depois
- Pedir à Lions a revisão e o merge (o Claude não faz merge).
- Para chegar aos clientes, seguir `winseccheck-publicacao`.
- Registrar em `docs/projeto/registro.md`: data, PR, o que mudou.
