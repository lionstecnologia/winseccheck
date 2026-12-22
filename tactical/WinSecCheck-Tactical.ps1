<#
.SYNOPSIS
    Carregador do WinSecCheck para o Tactical RMM.

.DESCRIPTION
    Cadastre ESTE arquivo uma unica vez no Scripts Manager do Tactical. A cada execucao ele
    baixa o WinSecCheck.ps1 do GitHub (branch ou tag em -Ref), confere a integridade e executa
    com os argumentos recebidos. Atualizou o repositorio? Nao precisa reenviar nada ao Tactical.

    Seguranca:
      - Com $ImpressaoDigitalLions preenchida, so executa o arquivo se ele estiver assinado
        (Authenticode) pelo certificado de assinatura de codigo da Lions. Recomendado.
      - Sem ela, executa o que estiver no GitHub naquele momento: quem tiver acesso de escrita
        ao repositorio passa a executar codigo como SYSTEM em todos os clientes.
      - Se o download falhar, usa a ultima copia baixada (que ja passou pela mesma checagem).

.PARAMETER Ref
    Branch ou tag do GitHub. 'main' acompanha sempre a ultima versao; uma tag (ex.: v2.0.0)
    congela a versao ate voce trocar o argumento no Tactical.

.EXAMPLE
    Script Arguments no Tactical:
      -Modo Auditoria
      -Modo Desempenho -Forcar
      -Ref v2.0.0 -Modo Desfazer -Forcar
#>
# Script simples (sem [CmdletBinding]): tudo que nao for -Ref fica em $args e e repassado
# ao WinSecCheck.ps1, por exemplo -Modo Desempenho -Forcar.
param(
    [string]$Ref = 'main'
)
$ArgumentosWinSecCheck = @($args)

$ErrorActionPreference = 'Stop'

# ---- CONFIGURACAO ----------------------------------------------------------
$Repositorio = 'lionstecnologia/winseccheck'
# Impressao digital (thumbprint) do certificado de assinatura de codigo da Lions.
# Deixe vazia so enquanto o certificado nao existir.
$ImpressaoDigitalLions = ''
# ---------------------------------------------------------------------------

$Pasta   = Join-Path $env:ProgramData 'WinSecCheck\app'
$Destino = Join-Path $Pasta 'WinSecCheck.ps1'
$Novo    = "$Destino.novo"
$Url     = "https://raw.githubusercontent.com/$Repositorio/$Ref/WinSecCheck.ps1"

function Test-Arquivo([string]$Caminho) {
    # Sintaxe valida
    $erros = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($Caminho, [ref]$null, [ref]$erros)
    if ($erros -and $erros.Count -gt 0) { return "erro de sintaxe: $($erros[0].Message)" }

    if (-not $ImpressaoDigitalLions) { return $null }

    # Assinatura: precisa existir, nao pode ter sido alterada e tem de ser do certificado da Lions.
    # 'NotTrusted'/'UnknownError' sao aceitos so porque o certificado pode ser interno (sem CA publica);
    # a confianca vem da impressao digital conferida abaixo.
    $sig = Get-AuthenticodeSignature -FilePath $Caminho
    if ($sig.Status -notin 'Valid', 'NotTrusted', 'UnknownError') { return "assinatura invalida ($($sig.Status))" }
    if (-not $sig.SignerCertificate) { return 'arquivo sem assinatura' }
    if ($sig.SignerCertificate.Thumbprint -ne $ImpressaoDigitalLions.Replace(' ', '').ToUpper()) {
        return "assinado por outro certificado ($($sig.SignerCertificate.Subject))"
    }
    return $null
}

if ($env:WINSECCHECK_TESTE -eq '1') { return }

try {
    New-Item -ItemType Directory -Path $Pasta -Force | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if (-not $ImpressaoDigitalLions) {
        Write-Output 'AVISO: sem verificacao de assinatura. Executando o que estiver no GitHub agora.'
    }

    $baixou = $false
    try {
        Invoke-WebRequest -Uri $Url -OutFile $Novo -UseBasicParsing -TimeoutSec 60
        $problema = Test-Arquivo $Novo
        if ($problema) {
            Remove-Item $Novo -Force
            Write-Output "ERRO: arquivo baixado de '$Ref' recusado: $problema. Nada foi executado."
            exit 1
        }
        Move-Item $Novo $Destino -Force
        $baixou = $true
    } catch {
        Remove-Item $Novo -Force -ErrorAction SilentlyContinue
        Write-Output "AVISO: nao foi possivel baixar de $Url ($($_.Exception.Message))."
    }

    if (-not $baixou) {
        if (-not (Test-Path $Destino)) { Write-Output 'ERRO: sem copia local para usar. Nada foi executado.'; exit 1 }
        $problema = Test-Arquivo $Destino
        if ($problema) { Write-Output "ERRO: copia local recusada: $problema. Nada foi executado."; exit 1 }
        Write-Output "Usando a ultima copia baixada ($((Get-Item $Destino).LastWriteTime.ToString('dd/MM/yyyy HH:mm')))."
    }

    $hash = (Get-FileHash $Destino -Algorithm SHA256).Hash
    Write-Output "WinSecCheck de '$Ref' | SHA256 $hash"

    $psArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Destino) + @($ArgumentosWinSecCheck)
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" @psArgs
    exit $LASTEXITCODE
} catch {
    Write-Output "ERRO: $($_.Exception.Message)"
    exit 1
}
