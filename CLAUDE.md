# WinSecCheck — contexto para o Claude

Auditoria de segurança, diagnóstico de lentidão e otimização reversível de Windows 10/11, da Lions Tecnologia. Roda nos clientes pelo **Tactical RMM como SYSTEM**: qualquer erro aqui vira código com privilégio máximo em toda a base.

## Regras inegociáveis
1. Nos clientes só roda script **assinado** com o certificado interno da Lions. Nenhum caminho pode executar código não assinado como SYSTEM sem `-PermitirSemAssinatura` explícito (só laboratório).
2. Toda mudança entra por pull request para `main`, com o check `ci` verde. Nunca push direto na `main`.
3. Nunca desligar Defender, Windows Update, firewall ou os agentes Wazuh, Tactical, MeshCentral, VPN e backup. Os testes em `tests/WinSecCheck.Tests.ps1` guardam essas listas.
4. Toda otimização é reversível (`-Modo Desfazer`) e funciona como SYSTEM sem usuário logado. Única exceção, aprovada pela Lions em 26/12/2026: a remoção dos apps da Store dentro do `-Modo Otimizar` (um clique no Tactical) não tem Desfazer; a lista `$AppxProtegidos` continua valendo e o runbook avisa.
5. Pastas de trabalho em `%ProgramData%\WinSecCheck` são só de Administradores e SYSTEM (`Protect-Pasta`). Não afrouxe.
6. Chave privada, PFX e senha do certificado nunca aparecem no chat, em log, em arquivo do repositório ou em cliente. Do certificado, o Claude só recebe a impressão digital.
7. Este repositório é **público**. Nome de cliente, nome de máquina e falha encontrada em cliente nunca entram em arquivo, commit, PR ou release: ficam no GLPI. Aqui, use "cliente piloto, chamado #N".

## O que exige autorização da Lions (pedir, uma de cada vez, antes de fazer)
- Criar ou alterar ambiente, segredo ou proteção de branch no GitHub.
- Criar tag, release, ou promover pre-release a estável.
- Fazer merge de pull request.
- Qualquer ação no Tactical ou em máquina de cliente (quem executa é o técnico).

## Estrutura
| Caminho | O que é |
| --- | --- |
| `WinSecCheck.ps1` | Script principal (estações) |
| `WinSecServer.ps1` | Varredura somente leitura para servidores |
| `install.ps1` | Instalador para atendimento manual (`irm \| iex`) |
| `tactical/WinSecCheck-Tactical.ps1` | Carregador cadastrado uma vez no Tactical |
| `scripts/` | Certificado (`Novo-CertificadoLions.ps1`) e assinatura (`Assinar-Scripts.ps1`) |
| `tests/` | Pester 5; `Executar-Testes.ps1` roda tudo |
| `.github/workflows/` | `ci` (todo PR) e `release` (tag `vX.Y.Z`) |
| `docs/projeto/` | Fases F0–F6 e registro |
| `docs/tactical.md` | Runbook do Tactical |

## Como verificar
Não há PowerShell neste ambiente: os testes rodam no GitHub Actions (Windows, PowerShell 5.1).
- Status do commit: `gh api repos/lionstecnologia/winseccheck/commits/<sha>/check-runs --jq '.check_runs[] | {name,status,conclusion,id}'`
- Falhas: `gh api repos/lionstecnologia/winseccheck/check-runs/<id>/annotations --jq '.[].message'`
- O PR só está pronto com `ci` = `success`.

## Como trabalhar
- Teste primeiro (Pester), ver falhar no CI, implementar, ver passar.
- Para testar funções sem executar o script: `$env:WINSECCHECK_TESTE='1'` antes de carregar (`.`) o arquivo.
- Arquivos `.ps1` só em ASCII e com LF (`.gitattributes`).
- Use as skills: `winseccheck-mudanca` (qualquer alteração), `winseccheck-publicacao` (nova versão), `winseccheck-diagnostico` (problema relatado), `winseccheck-execucao-de-fase` (fases do projeto).
