---
name: winseccheck-diagnostico
description: "Use ao investigar problema com o WinSecCheck no Tactical ou em cliente — \"carregador recusou\", \"assinatura inválida\", \"auditoria travou\", \"código de saída 1\", \"desfazer não voltou\". Uma hipótese por vez."
---

# Diagnóstico — LIONS

Peça ao técnico a saída do Tactical (Save as Note) e, se houver, `C:\ProgramData\WinSecCheck\log_*.txt`. Uma hipótese por vez; registre no chamado.

## Pela mensagem
| Mensagem | Causa provável | O que fazer |
| --- | --- | --- |
| `impressao digital da Lions nao configurada` | Carregador antigo ou sem configuração | Recadastrar o carregador da release estável |
| `arquivo baixado recusado: sem assinatura` | Release publicada sem assinar, ou URL errada | Conferir assets da release; nunca usar `-PermitirSemAssinatura` em cliente |
| `...HashMismatch` | Arquivo alterado no caminho (proxy, antivírus) ou adulterado | Tratar como incidente: avisar a Lions, não repetir até entender |
| `assinado por outro certificado` | Certificado trocado sem atualizar o carregador, ou adulteração | Conferir impressão digital do carregador × release |
| `sem copia local para usar` | Sem acesso ao GitHub e primeira execução | Liberar `github.com` e `objects.githubusercontent.com` no proxy/firewall |
| `[SEGURANCA] Removido ...` | Arquivo de outro dono na pasta de trabalho | Verificar quem criou; pode ser tentativa de elevação |
| `ERRO: ... (linha N: ...)` | Erro no WinSecCheck | Reproduzir em laboratório; abrir mudança com teste que reproduz |
| Código 2 | `-Modo Menu` como SYSTEM | Usar `-Modo Auditoria` ou `-Forcar` |

## Desfazer não voltou
1. Existe `C:\ProgramData\WinSecCheck\desfazer_*.json`? Se não, nada foi registrado.
2. Efeitos visuais e inicialização por usuário só voltam no próximo logon.
3. Itens de usuário só são desfeitos se o usuário estiver com sessão aberta.

## Depois
Causa no código: abrir mudança (`winseccheck-mudanca`) com um teste que reproduz o problema primeiro.
