<#
.SYNOPSIS
    Assina scripts com o certificado da Lions e confere cada assinatura.

.DESCRIPTION
    Usado pelo workflow de release. Lanca erro (e nao deixa nada meio assinado passar) se o
    certificado nao for o esperado, se a senha estiver errada ou se alguma assinatura nao conferir.
    -ServidorCarimbo '' desliga o carimbo de tempo (somente testes).
#>
param(
    [Parameter(Mandatory = $true)][string]$CaminhoPfx,
    [Parameter(Mandatory = $true)][Security.SecureString]$Senha,
    [Parameter(Mandatory = $true)][string[]]$Arquivos,
    [Parameter(Mandatory = $true)][string]$ImpressaoEsperada,
    [string]$ServidorCarimbo = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'

# Mesma regra de aceitacao que o carregador usa nos clientes
$env:WINSECCHECK_TESTE = '1'
try { . (Join-Path $PSScriptRoot '..\tactical\WinSecCheck-Tactical.ps1') }
finally { $env:WINSECCHECK_TESTE = $null }

$esperada = ($ImpressaoEsperada -replace '\s', '').ToUpper()
$cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($CaminhoPfx, $Senha, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
if ($cert.Thumbprint -ne $esperada) {
    throw "O PFX e do certificado $($cert.Thumbprint), mas o esperado e $esperada. Nada foi assinado."
}
if (-not $cert.HasPrivateKey) { throw 'O PFX nao contem a chave privada.' }

foreach ($a in $Arquivos) {
    $p = @{ FilePath = $a; Certificate = $cert; HashAlgorithm = 'SHA256' }
    if ($ServidorCarimbo) { $p.TimestampServer = $ServidorCarimbo }
    $r = Set-AuthenticodeSignature @p
    if (-not $r.SignerCertificate) { throw "Falha ao assinar $a ($($r.StatusMessage))." }
    $problema = Test-AssinaturaLions $a $esperada
    if ($problema) { throw "Assinatura de $a nao confere: $problema" }
    Write-Host "Assinado: $(Split-Path $a -Leaf)"
}
