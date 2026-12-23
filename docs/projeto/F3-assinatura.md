# F3 — Certificado e publicação assinada

**Pré-requisito:** F2. **Critério de pronto:** ambiente `assinatura` com revisor e os dois segredos; impressão digital conhecida.

Executado pela Lions (o Claude orienta e nunca recebe PFX ou senha):
1. Num computador de administrador da Lions, com o repositório clonado: `.\scripts\Novo-CertificadoLions.ps1 -Saida C:\Lions\certificado` (senha com 16+ caracteres).
2. Guardar `lions-assinatura.pfx` e a senha no cofre de senhas da Lions.
3. GitHub > Settings > Environments > New environment `assinatura`: Required reviewers = responsável da Lions; Deployment branches/tags = tags `v*.*.*`.
4. No ambiente, segredos `LIONS_PFX_BASE64` (conteúdo de `lions-assinatura-pfx-base64.txt`) e `LIONS_PFX_SENHA`. Apagar o `.txt`.
5. Informar ao Claude só a impressão digital.

Validade do certificado: 3 anos. Renovar 60 dias antes (repetir esta fase e a F4).

Alternativa em Linux (sem o script de Windows): OpenSSL, `openssl req -x509 -newkey rsa:3072 -sha256 -days 1095` com extensões `keyUsage=digitalSignature` e `extendedKeyUsage=codeSigning`, e PFX com `-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1` (formato que o Windows do GitHub Actions importa). Foi o caminho usado em 22/12/2026.
