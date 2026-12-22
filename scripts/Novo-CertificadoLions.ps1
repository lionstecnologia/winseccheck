<#
.SYNOPSIS
    Cria o certificado interno de assinatura de codigo da Lions (executar UMA vez).

.DESCRIPTION
    Rode no computador de um administrador da Lions, nunca em cliente.
    Gera, na pasta -Saida:
      lions-assinatura.pfx             chave privada protegida pela senha (guarde em cofre de senhas)
      lions-assinatura.cer             certificado publico (pode ser compartilhado)
      lions-assinatura-pfx-base64.txt  conteudo do segredo LIONS_PFX_BASE64 do GitHub (apague depois de colar)
    A chave privada nao fica no repositorio de certificados do Windows e a senha nunca e gravada.
    Devolve a impressao digital, que vai no carregador e no instalador.

.EXAMPLE
    .\scripts\Novo-CertificadoLions.ps1 -Saida C:\Lions\certificado
#>
param(
    [Parameter(Mandatory = $true)][string]$Saida,
    [Security.SecureString]$Senha
)
$ErrorActionPreference = 'Stop'

if (-not $Senha) {
    $Senha = Read-Host 'Senha para proteger o PFX (minimo 16 caracteres)' -AsSecureString
    $confirma = Read-Host 'Repita a senha' -AsSecureString
    $p1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($Senha))
    $p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirma))
    if ($p1 -ne $p2) { throw 'As senhas nao conferem.' }
    if ($p1.Length -lt 16) { throw 'Use uma senha com pelo menos 16 caracteres.' }
    $p1 = $null; $p2 = $null
}

New-Item -ItemType Directory -Path $Saida -Force | Out-Null
$pfx = Join-Path $Saida 'lions-assinatura.pfx'
$cer = Join-Path $Saida 'lions-assinatura.cer'
$b64 = Join-Path $Saida 'lions-assinatura-pfx-base64.txt'

$cert = New-SelfSignedCertificate -Type CodeSigningCert `
    -Subject 'CN=Lions Tecnologia - Assinatura de Codigo' `
    -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3) `
    -CertStoreLocation Cert:\CurrentUser\My
try {
    Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $Senha | Out-Null
    Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    [Convert]::ToBase64String([IO.File]::ReadAllBytes($pfx)) | Set-Content -Path $b64 -Encoding Ascii
} finally {
    # A chave privada so existe no PFX protegido por senha
    Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host "Impressao digital: $($cert.Thumbprint)" -ForegroundColor Green
Write-Host "Validade: ate $($cert.NotAfter.ToString('dd/MM/yyyy'))"
Write-Host 'Proximos passos:'
Write-Host "  1. Guarde $pfx e a senha num cofre de senhas da Lions."
Write-Host "  2. No GitHub, ambiente 'assinatura': segredo LIONS_PFX_BASE64 = conteudo de $b64; segredo LIONS_PFX_SENHA = a senha."
Write-Host "  3. Apague $b64."
Write-Host '  4. Informe ao Claude somente a impressao digital acima (nunca o PFX ou a senha).'

[pscustomobject]@{ Impressao = $cert.Thumbprint; Validade = $cert.NotAfter; Pfx = $pfx; Cer = $cer }
