# Registro

| Data | Fase | O que foi feito | Evidência | Autorizado por |
| --- | --- | --- | --- | --- |
| 2026-12-22 | F0 | Linha de base registrada | `main` 66bcd15 | — |
| 2026-12-22 | F1–F2, código F4/F3 | CI, testes, correções, carregador, instalador, scripts de certificado e release | PR #3, check `ci` verde | Lions (aprovou o design no chat) |
| 2026-12-22 | F3 | Certificado gerado no Linux (OpenSSL, RSA 3072, 3 anos); ambiente `assinatura` com revisor `lionstecnologia` e só tags `v*.*.*`; segredos `LIONS_PFX_BASE64` e `LIONS_PFX_SENHA` | Saída de `gh api .../environments/assinatura` e `gh secret list` | Lions (executou) |
| 2026-12-22 | F4 | Impressão digital `2CAA1AD73E4E9B9C7051A62E06F70DCE69A7BB2C` gravada no carregador e no instalador | PR #3, check `ci` | Lions (informou a impressão) |
| 2026-12-24 | Projeto firewall | Levantamento (`-Modo Firewall`), ativação com volta automática (`FirewallAtivar`), confirmação (`FirewallConfirmar`) e desfazer; Corrigir não liga mais o firewall sozinho | PR #5, check `ci` verde (153 testes, incluindo ativação real no Windows do CI) | Lions (aprovou design e plano no chat) |
