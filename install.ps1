# =====================================================================
#  WinSecCheck - Instalador remoto
#  Uso:   irm https://raw.githubusercontent.com/lionstecnologia/winseccheck/v2.0.0/install.ps1 | iex
#  Com parametros:
#         & ([scriptblock]::Create((irm https://raw.githubusercontent.com/lionstecnologia/winseccheck/v2.0.0/install.ps1))) -Modo Auditoria
#  Clientes gerenciados: cadastre o WinSecCheck.ps1 no Script Manager do Tactical RMM em vez de usar este instalador.
# =====================================================================
& {
    $ErrorActionPreference = 'Stop'

    # ---- VERSAO PUBLICADA (tag do GitHub) E HASHES SHA256 ----
    # A cada nova versao: crie a tag no GitHub, atualize $Versao e os dois hashes
    # (Get-FileHash .\WinSecCheck.ps1 -Algorithm SHA256). Nunca aponte para 'main':
    # um commit novo (ou uma conta comprometida) mudaria o que roda nos clientes.
    $Versao        = 'v2.0.0'
    $Base          = "https://raw.githubusercontent.com/lionstecnologia/winseccheck/$Versao"
    $UrlInstalador = "$Base/install.ps1"
    $UrlScript     = "$Base/WinSecCheck.ps1"
    $HashEsperado  = '7A4BC50A5C9AD3BD9E6EBA882EEF148305DDD13FF4ABDD1F126966FAACB0686F'
    $UrlServidor   = "$Base/WinSecServer.ps1"
    $HashServidor  = 'E879289F0F894963DCC04AEA9F8A1E45BD26DA387A0A46D27CBE0480FFD77E98'
    # ---------------------------------------------------------

    $Destino      = Join-Path $env:ProgramData 'WinSecCheck\app\WinSecCheck.ps1'
    $ArgsRepassar = @($args)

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
    $ArgsSemFlag = @($ArgsRepassar | Where-Object { $_ -notin '-Servidor', '-Estacao' })

    # Servidor: baixa e executa a varredura de servidor (WinSecServer.ps1)
    if ($modoServidor) {
        $UrlScript    = $UrlServidor
        $HashEsperado = $HashServidor
        $Destino      = Join-Path $env:ProgramData 'WinSecCheck\app\WinSecServer.ps1'
    }

    # ---- Download do script principal (como arquivo, sem corromper) ----
    New-Item -ItemType Directory -Path (Split-Path $Destino) -Force | Out-Null
    Write-Host "Baixando $(Split-Path $Destino -Leaf)..." -ForegroundColor Cyan
    try {
        Invoke-WebRequest -Uri $UrlScript -OutFile $Destino -UseBasicParsing
    } catch {
        Write-Host "Falha no download: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # ---- Verificacao de integridade (obrigatoria) ----
    if ($HashEsperado -notmatch '^[0-9a-fA-F]{64}$') {
        Remove-Item $Destino -Force -ErrorAction SilentlyContinue
        Write-Host 'ATENCAO: instalador sem hash SHA256 configurado. Execucao cancelada.' -ForegroundColor Red
        return
    }
    $hash = (Get-FileHash -Path $Destino -Algorithm SHA256).Hash
    if ($hash -ne $HashEsperado.ToUpper()) {
        Remove-Item $Destino -Force
        Write-Host "ATENCAO: o arquivo baixado nao confere com o hash da versao $Versao. Execucao cancelada." -ForegroundColor Red
        Write-Host "  Esperado: $($HashEsperado.ToUpper())" -ForegroundColor Red
        Write-Host "  Obtido:   $hash" -ForegroundColor Red
        return
    }

    $erros = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($Destino, [ref]$null, [ref]$erros)
    if ($erros) {
        Write-Host "Arquivo baixado com erro de sintaxe (linha $($erros[0].Extent.StartLineNumber)): $($erros[0].Message)" -ForegroundColor Red
        return
    }

    Unblock-File -Path $Destino -ErrorAction SilentlyContinue

    # ---- Execucao (sempre no Windows PowerShell 5.1) ----
    Write-Host "Iniciando WinSecCheck $Versao (hash conferido)..." -ForegroundColor Green
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Destino @ArgsSemFlag
} @args
