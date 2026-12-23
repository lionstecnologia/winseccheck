# =====================================================================
#  WinSecCheck - Instalador para atendimento manual
#  Uso (PowerShell como Administrador):
#         irm https://github.com/lionstecnologia/winseccheck/releases/latest/download/install.ps1 | iex
#  Com parametros:
#         & ([scriptblock]::Create((irm https://github.com/lionstecnologia/winseccheck/releases/latest/download/install.ps1))) -Modo Auditoria
#
#  So executa o WinSecCheck/WinSecServer se a assinatura for do certificado da Lions.
#  Limite: este instalador chega por "irm | iex" e nao tem a propria assinatura conferida.
#  Clientes gerenciados usam o carregador do Tactical (tactical/WinSecCheck-Tactical.ps1).
# =====================================================================
& {
    $ErrorActionPreference = 'Stop'

    # ---- CONFIGURACAO ----
    $Base = 'https://github.com/lionstecnologia/winseccheck/releases/latest/download'
    $UrlInstalador = "$Base/install.ps1"
    $UrlScript = "$Base/WinSecCheck.ps1"
    $UrlServidor = "$Base/WinSecServer.ps1"
    # Impressao digital (thumbprint) do certificado de assinatura de codigo da Lions.
    $ImpressaoDigitalLions = '2CAA1AD73E4E9B9C7051A62E06F70DCE69A7BB2C'
    $SidAdministradores = 'S-1-5-32-544'
    $SidSystem = 'S-1-5-18'
    # ----------------------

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
    function Test-Sintaxe([string]$Caminho) {
        $erros = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($Caminho, [ref]$null, [ref]$erros)
        if ($erros -and $erros.Count -gt 0) { return "erro de sintaxe: $($erros[0].Message)" }
        return $null
    }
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

    $Pasta        = Join-Path $env:ProgramData 'WinSecCheck\app'
    $Destino      = Join-Path $Pasta 'WinSecCheck.ps1'
    $ArgsRepassar = @($args)
    $SemAssinatura = $ArgsRepassar -contains '-PermitirSemAssinatura'

    # TLS 1.2 (necessario em Windows/PowerShell mais antigos)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # ---- Verifica versao do PowerShell (o WinSecCheck exige 5.1) ----
    if ($PSVersionTable.PSVersion.Major -lt 5) {
        Write-Host "PowerShell $($PSVersionTable.PSVersion) detectado. O WinSecCheck exige o PowerShell 5.1." -ForegroundColor Red
        Write-Host 'Instale o Windows Management Framework 5.1 (KB3191564) e reinicie o computador:' -ForegroundColor Yellow
        Write-Host '  https://www.microsoft.com/download/details.aspx?id=54616' -ForegroundColor Yellow
        return
    }

    # ---- Elevacao automatica para Administrador ----
    $identidade = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = ([Security.Principal.WindowsPrincipal]$identidade).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host 'Solicitando permissao de Administrador...' -ForegroundColor Yellow
        $argTexto = ($ArgsRepassar | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ' '
        $comando  = "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; & ([scriptblock]::Create((Invoke-RestMethod '$UrlInstalador'))) $argTexto"
        $codificado = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($comando))
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -EncodedCommand $codificado"
        return
    }

    # ---- Deteccao automatica: servidor ou estacao ----
    # -Servidor forca a varredura de servidor; -Estacao forca o WinSecCheck.
    $modoServidor = $false
    if ($ArgsRepassar -contains '-Servidor') {
        $modoServidor = $true
    } elseif ($ArgsRepassar -notcontains '-Estacao') {
        $os = Get-CimInstance Win32_OperatingSystem
        if ($os.ProductType -ne 1) {
            Write-Host "Windows Server detectado ($($os.Caption)): executando a varredura de SERVIDOR (somente leitura)." -ForegroundColor Yellow
            $modoServidor = $true
        } else {
            # Windows de estacao que pode estar atuando como servidor
            $bancos = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(MSSQL|Firebird|MySQL|MariaDB|postgresql|OracleService|MongoDB)' })
            $pastas = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -notmatch '\$$' })
            if (($bancos.Count -gt 0 -or $pastas.Count -gt 0) -and $ArgsRepassar.Count -eq 0) {
                Write-Host 'Este computador parece atuar como SERVIDOR:' -ForegroundColor Yellow
                if ($bancos.Count) { Write-Host "  Bancos de dados: $(($bancos.DisplayName) -join ', ')" -ForegroundColor Yellow }
                if ($pastas.Count) { Write-Host "  Pastas compartilhadas: $(($pastas.Name) -join ', ')" -ForegroundColor Yellow }
                $resp = Read-Host 'Executar a varredura de SERVIDOR (recomendado, nao altera nada)? [S/N]'
                $modoServidor = ($resp -match '^(s|sim|y|yes)$')
            }
        }
    }
    $ArgsSemFlag = @($ArgsRepassar | Where-Object { $_ -notin '-Servidor', '-Estacao', '-PermitirSemAssinatura' })

    if (-not $ImpressaoDigitalLions -and -not $SemAssinatura) {
        Write-Host 'ATENCAO: impressao digital da Lions nao configurada neste instalador. Execucao cancelada.' -ForegroundColor Red
        return
    }

    # Servidor: baixa e executa a varredura de servidor (WinSecServer.ps1)
    if ($modoServidor) {
        $UrlScript    = $UrlServidor
        $Destino      = Join-Path $Pasta 'WinSecServer.ps1'
    }

    # ---- Download para arquivo temporario (.ps1, para a assinatura poder ser conferida) ----
    Protect-Pasta $Pasta @('*.ps1')
    $Novo = Join-Path $Pasta ('novo_' + (Split-Path $Destino -Leaf))
    Write-Host "Baixando $(Split-Path $Destino -Leaf)..." -ForegroundColor Cyan
    try {
        Invoke-WebRequest -Uri $UrlScript -OutFile $Novo -UseBasicParsing
    } catch {
        Remove-Item $Novo -Force -ErrorAction SilentlyContinue
        Write-Host "Falha no download: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # ---- Verificacao: assinatura da Lions (ou so sintaxe com -PermitirSemAssinatura) ----
    if ($SemAssinatura) {
        Write-Host 'AVISO: -PermitirSemAssinatura ativo (somente laboratorio). Assinatura NAO conferida.' -ForegroundColor Yellow
        $problema = Test-Sintaxe $Novo
    } else {
        $problema = Test-AssinaturaLions $Novo $ImpressaoDigitalLions
    }
    if ($problema) {
        Remove-Item $Novo -Force -ErrorAction SilentlyContinue
        Write-Host "ATENCAO: arquivo baixado recusado: $problema. Execucao cancelada." -ForegroundColor Red
        return
    }
    Move-Item $Novo $Destino -Force

    Unblock-File -Path $Destino -ErrorAction SilentlyContinue

    # ---- Execucao (sempre no Windows PowerShell 5.1) ----
    $verificacao = if ($SemAssinatura) { 'SEM conferir assinatura' } else { 'assinatura da Lions conferida' }
    Write-Host "Iniciando $(Split-Path $Destino -Leaf) ($verificacao)..." -ForegroundColor Green
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Destino @ArgsSemFlag
} @args
