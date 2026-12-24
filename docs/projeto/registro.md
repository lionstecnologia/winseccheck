# Registro

| Data | Fase | O que foi feito | Evidência | Autorizado por |
| --- | --- | --- | --- | --- |
| 2026-12-22 | F0 | Linha de base registrada | `main` 66bcd15 | — |
| 2026-12-22 | F1–F2, código F4/F3 | CI, testes, correções, carregador, instalador, scripts de certificado e release | PR #3, check `ci` verde | Lions (aprovou o design no chat) |
| 2026-12-22 | F3 | Certificado gerado no Linux (OpenSSL, RSA 3072, 3 anos); ambiente `assinatura` com revisor `lionstecnologia` e só tags `v*.*.*`; segredos `LIONS_PFX_BASE64` e `LIONS_PFX_SENHA` | Saída de `gh api .../environments/assinatura` e `gh secret list` | Lions (executou) |
| 2026-12-22 | F4 | Impressão digital `2CAA1AD73E4E9B9C7051A62E06F70DCE69A7BB2C` gravada no carregador e no instalador | PR #3, check `ci` | Lions (informou a impressão) |
| 2026-12-22 | F5 | Tag `v2.0.0` criada pela Lions (a sessão do Claude não pode criar tags); assinatura aprovada; release pre-release com 4 scripts assinados (`2CAA1AD7…BB2C`) e carimbo de tempo DigiCert | Release v2.0.0, `SHA256SUMS.txt` conferido | Lions |
| 2026-12-23 | F5 | Carregador cadastrado no Tactical; `-Versao v2.0.0 -Modo Auditoria` ok em DESKTOP-84G4JS1 e DESKTOP-7Q32UD0 (Estação do Café). Achados: firewall desligado nos 3 perfis nas duas | Saída do Tactical | Lions |
| 2026-12-24 | F6 | Proteção da `main`: PR obrigatório, check `ci`, vale para administradores, sem force push/exclusão; branches antigas apagadas | `gh api .../branches/main/protection` | Lions (executou) |
| 2026-12-24 | — | Versão 2.0.1: acentos na saída do Tactical, limite de temperatura por tipo de disco, auditoria fora da própria medição, dica do canal estável | PR #4, check `ci` | — |
| 2026-12-24 | Projeto firewall | Levantamento (`-Modo Firewall`), ativação com volta automática (`FirewallAtivar`), confirmação (`FirewallConfirmar`) e desfazer; Corrigir não liga mais o firewall sozinho | PR #5, check `ci` verde (153 testes, incluindo ativação real no Windows do CI) | Lions (aprovou design e plano no chat) |
| 2026-12-24 | — | Versão 2.1.0: junta os ajustes da 2.0.1 (PR #4) e o firewall das estações (PR #5); a tag `v2.0.1` não será criada | PR de versão, check `ci` verde | Lions (aprovou no chat) |
