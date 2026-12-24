<#
.SYNOPSIS
    Carregador do WinSecCheck para o Tactical RMM (Lions Tecnologia).

.DESCRIPTION
    Cadastre ESTE arquivo uma unica vez no Scripts Manager do Tactical. A cada execucao ele
    baixa o WinSecCheck.ps1 de uma release do GitHub, confere a assinatura Authenticode do
    certificado da Lions e so entao executa, repassando os demais argumentos.

    - Baixa de releases, nunca do codigo-fonte: o fonte nao e assinado.
    - Recusa arquivo sem assinatura, alterado depois de assinado ou assinado por outro
      certificado. Nesses casos nada e executado (codigo de saida 1).
    - Se o GitHub estiver fora do ar, usa a ultima copia baixada, conferida da mesma forma.

.PARAMETER Canal
    estavel (padrao): ultima release estavel. piloto: release mais nova, inclusive pre-release.

.PARAMETER Versao
    Versao fixa, ex.: v2.0.0. Tem prioridade sobre o canal. Use para voltar uma versao.

.PARAMETER PermitirSemAssinatura
    Somente laboratorio: executa sem conferir assinatura. Nunca use em clientes.

.EXAMPLE
    Script Arguments no Tactical:
      -Modo Auditoria
      -Canal piloto -Modo Desempenho -Forcar
      -Versao v2.0.0 -Modo Desfazer -Forcar

.NOTES
    Codigos de saida: os do WinSecCheck (0 concluido, 1 erro, 2 menu sem usuario);
    1 tambem quando o carregador recusa ou nao consegue obter o script.
#>
# Script simples (sem [CmdletBinding]): argumentos que nao sao do carregador ficam em $args
# e sao repassados ao WinSecCheck.ps1, por exemplo -Modo Desempenho -Forcar.
param(
    [ValidateSet('estavel', 'piloto')]
    [string]$Canal = 'estavel',
    [string]$Versao = '',
    [switch]$PermitirSemAssinatura
)
$ArgumentosWinSecCheck = @($args)

# ---- CONFIGURACAO ----------------------------------------------------------
$Repositorio = 'lionstecnologia/winseccheck'
# Impressao digital (thumbprint) do certificado de assinatura de codigo da Lions.
# Enquanto estiver vazia, o carregador recusa executar (exceto -PermitirSemAssinatura).
$ImpressaoDigitalLions = '2CAA1AD73E4E9B9C7051A62E06F70DCE69A7BB2C'
$ArquivoScript = 'WinSecCheck.ps1'
$PastaApp = Join-Path $env:ProgramData 'WinSecCheck\app'
# ---------------------------------------------------------------------------

# ---- Pastas de trabalho protegidas ----
# Pastas em ProgramData aceitam arquivos criados por usuarios comuns. Como o script roda como
# SYSTEM/Administrador, um arquivo plantado ali (script ou registro de desfazer) viraria
# execucao com privilegio maximo. Por isso: so Administradores e SYSTEM acessam a pasta, e
# arquivos sensiveis de outro dono sao descartados.
$SidAdministradores = 'S-1-5-32-544'
$SidSystem = 'S-1-5-18'

function Get-DonoSid([string]$Caminho) {
    (Get-Acl -LiteralPath $Caminho).GetOwner([Security.Principal.SecurityIdentifier]).Value
}

function Set-DonoAdministradores([string]$Caminho) {
    $acl = Get-Acl -LiteralPath $Caminho
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier($SidAdministradores)))
    Set-Acl -LiteralPath $Caminho -AclObject $acl
}

function Protect-Pasta([string]$Caminho, [string[]]$Sensiveis) {
    New-Item -ItemType Directory -Path $Caminho -Force | Out-Null
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $heranca = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in $SidAdministradores, $SidSystem) {
        $regra = New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', $heranca, 'None', 'Allow')
        $acl.AddAccessRule($regra)
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier($SidAdministradores)))
    Set-Acl -LiteralPath $Caminho -AclObject $acl

    $eu = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($f in $Sensiveis) {
        foreach ($a in Get-ChildItem -LiteralPath $Caminho -Filter $f -File -Recurse -Force -ErrorAction SilentlyContinue) {
            $dono = Get-DonoSid $a.FullName
            if ($dono -notin $SidAdministradores, $SidSystem, $eu) {
                Remove-Item -LiteralPath $a.FullName -Force
                Write-Host "  [SEGURANCA] Removido $($a.Name): criado por outro usuario ($dono)." -ForegroundColor Yellow
            }
        }
    }
}

# O Tactical le a saida como UTF-8; sem isto os acentos do Windows em portugues se perdem.
# Vale tambem para o WinSecCheck filho, que usa o mesmo console.
function Set-SaidaUtf8 {
    if ([Console]::IsOutputRedirected) {
        try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { }
    }
}

function Get-UrlArquivo([string]$Canal, [string]$Versao, [string]$Arquivo) {
    $base = "https://github.com/$Repositorio/releases"
    if ($Versao) {
        if ($Versao -notmatch '^v\d+\.\d+\.\d+$') { throw "Versao invalida: '$Versao' (use o formato v2.0.0)" }
        return "$base/download/$Versao/$Arquivo"
    }
    if ($Canal -eq 'piloto') {
        $rel = @(Invoke-RestMethod -Uri "https://api.github.com/repos/$Repositorio/releases?per_page=1" -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop)
        $tag = $rel[0].tag_name
        if (-not $tag -or $tag -notmatch '^v\d+\.\d+\.\d+$') { throw 'Nenhuma release valida encontrada no canal piloto.' }
        return "$base/download/$tag/$Arquivo"
    }
    return "$base/latest/download/$Arquivo"
}

function Test-Sintaxe([string]$Caminho) {
    $erros = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($Caminho, [ref]$null, [ref]$erros)
    if ($erros -and $erros.Count -gt 0) { return "erro de sintaxe: $($erros[0].Message)" }
    return $null
}

# Devolve $null quando o arquivo pode ser executado; senao, o motivo da recusa.
function Test-AssinaturaLions([string]$Caminho, [string]$Impressao) {
    $esperada = ($Impressao -replace '\s', '').ToUpper()
    if (-not $esperada) { return 'impressao digital da Lions nao configurada' }
    $problema = Test-Sintaxe $Caminho
    if ($problema) { return $problema }

    $sig = Get-AuthenticodeSignature -FilePath $Caminho
    if ($sig.Status -eq 'NotSigned' -or -not $sig.SignerCertificate) { return "sem assinatura ($($sig.Status))" }
    # NotTrusted/UnknownError: a cadeia nao chega a uma CA publica (certificado interno).
    # A confianca vem da impressao digital conferida abaixo. Qualquer outro status recusa.
    if ($sig.Status -notin 'Valid', 'NotTrusted', 'UnknownError') { return "assinatura invalida ($($sig.Status))" }
    if ($sig.SignerCertificate.Thumbprint -ne $esperada) {
        return "assinado por outro certificado ($($sig.SignerCertificate.Subject))"
    }
    return $null
}

function Test-ArquivoPermitido([string]$Caminho) {
    if ($PermitirSemAssinatura) { return Test-Sintaxe $Caminho }
    return Test-AssinaturaLions $Caminho $ImpressaoDigitalLions
}

# Executa o WinSecCheck num Windows PowerShell 5.1 separado e devolve o codigo de saida.
function Invoke-WinSecCheck([string]$Caminho, [string[]]$Argumentos) {
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $lista = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Caminho) + @($Argumentos)
    & $ps @lista | Out-Host
    return [int]$LASTEXITCODE
}

# Fluxo completo. Mensagens vao para o host (o Tactical as captura); devolve so o codigo de saida.
function Invoke-Carregador {
    if (-not $ImpressaoDigitalLions -and -not $PermitirSemAssinatura) {
        Write-Host 'ERRO: impressao digital da Lions nao configurada no carregador. Nada foi executado.'
        return 1
    }
    if ($PermitirSemAssinatura) { Write-Host 'AVISO: -PermitirSemAssinatura ativo (somente laboratorio). Assinatura NAO conferida.' }

    Protect-Pasta $PastaApp @('*.ps1')
    $destino = Join-Path $PastaApp $ArquivoScript
    # O nome temporario precisa terminar em .ps1: o Windows escolhe como conferir a assinatura pela extensao
    $novo = Join-Path $PastaApp ('novo_' + $ArquivoScript)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $origem = $null
    try {
        $url = Get-UrlArquivo $Canal $Versao $ArquivoScript
        Invoke-WebRequest -Uri $url -OutFile $novo -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        $origem = $url
    } catch {
        Remove-Item $novo -Force -ErrorAction SilentlyContinue
        Write-Host "AVISO: nao foi possivel obter o script do GitHub ($($_.Exception.Message))."
        if (-not $Versao -and $Canal -eq 'estavel') {
            Write-Host '  Dica: se ainda nao ha versao estavel publicada (so pre-release), use -Versao vX.Y.Z ou -Canal piloto.'
        }
    }

    if ($origem) {
        $problema = Test-ArquivoPermitido $novo
        if ($problema) {
            Remove-Item $novo -Force -ErrorAction SilentlyContinue
            Write-Host "ERRO: arquivo baixado recusado: $problema. Nada foi executado."
            return 1
        }
        Move-Item $novo $destino -Force
    } else {
        if (-not (Test-Path $destino)) { Write-Host 'ERRO: sem copia local para usar. Nada foi executado.'; return 1 }
        $problema = Test-ArquivoPermitido $destino
        if ($problema) { Write-Host "ERRO: copia local recusada: $problema. Nada foi executado."; return 1 }
        $origem = "copia local de $((Get-Item $destino).LastWriteTime.ToString('dd/MM/yyyy HH:mm'))"
    }

    $hash = (Get-FileHash $destino -Algorithm SHA256).Hash
    Write-Host "WinSecCheck: $origem | SHA256 $hash"
    return (Invoke-WinSecCheck $destino $ArgumentosWinSecCheck)
}

if ($env:WINSECCHECK_TESTE -eq '1') { return }

try {
    Set-SaidaUtf8
    exit (Invoke-Carregador)
} catch {
    Write-Host "ERRO: $($_.Exception.Message)"
    exit 1
}
