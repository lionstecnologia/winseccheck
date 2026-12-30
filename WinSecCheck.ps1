<#
.SYNOPSIS
    WinSecCheck - Auditoria de seguranca, correcao automatica e remocao de bloatware para Windows 10/11.

.DESCRIPTION
    Verifica: antivirus/Defender, firewall, Windows Update, UAC, SMBv1, PowerShell v2,
    conta Convidado, AutoRun, RDP/NLA, WDigest, Secure Boot, TPM, BitLocker, LSA,
    administradores locais, contas sem senha, servicos criticos, disco, uptime,
    travamentos, programas de inicializacao e aplicativos indesejados.

    DESEMPENHO: mede CPU, memoria e latencia de disco, identifica os processos
    que mais consomem, tempo de boot e o que atrasa a inicializacao, tipo e
    saude dos discos (SSD/HD, desgaste, temperatura, erros), plano de energia,
    efeitos visuais, arquivo de paginacao, drivers com problema e espaco
    ocupado por caches. Otimiza de forma REVERSIVEL (-Modo Desfazer).

    Corrige o que for seguro corrigir automaticamente (sempre com confirmacao,
    a menos que -Forcar seja usado), cria ponto de restauracao antes das mudancas
    e gera relatorio HTML + CSV + log.

.EXAMPLE
    .\WinSecCheck.ps1
        Abre o menu interativo.
.EXAMPLE
    .\WinSecCheck.ps1 -Modo Auditoria
        Somente leitura. Gera relatorio, nao altera nada.
.EXAMPLE
    .\WinSecCheck.ps1 -Modo Corrigir -RemoverBloatware
        Auditoria + correcoes (pergunta antes de cada uma) + remocao de bloatware.
.EXAMPLE
    .\WinSecCheck.ps1 -Modo Completo -Forcar
        Tudo, sem perguntas (uso em tarefa agendada / implantacao).
.EXAMPLE
    .\WinSecCheck.ps1 -Modo Desempenho
        Diagnostico de lentidao + otimizacoes (pergunta antes de cada uma).
.EXAMPLE
    .\WinSecCheck.ps1 -Modo Desfazer
.EXAMPLE
    .\WinSecCheck.ps1 -Modo Firewall
    Levantamento do firewall (somente leitura). Rodar de hora em hora por 5 dias uteis.
.EXAMPLE
    .\WinSecCheck.ps1 -Modo FirewallAtivar -Forcar -MinutosVolta 120
    Liga o firewall com as liberacoes propostas; volta sozinho em 120 min se nao for confirmado.
.EXAMPLE
    .\WinSecCheck.ps1 -Modo FirewallConfirmar -Forcar
        Reverte as otimizacoes de desempenho registradas na ultima execucao.

.NOTES
    Efeitos visuais, inicializacao e programas por usuario sao tratados em
    todos os perfis carregados (HKEY_USERS), inclusive quando executado como
    SYSTEM pelo Tactical RMM.
    Com -Forcar, so sao desativados na inicializacao os programas da lista
    $InicializacaoDispensavel; os demais exigem confirmacao.

    Execute como Administrador no Windows PowerShell 5.1 (powershell.exe):
    powershell.exe -ExecutionPolicy Bypass -File .\WinSecCheck.ps1
#>
#Requires -RunAsAdministrator
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Auditoria', 'Corrigir', 'Completo', 'Desempenho', 'Otimizar', 'Desfazer', 'Firewall', 'FirewallAtivar', 'FirewallConfirmar')]
    [string]$Modo = 'Menu',
    [switch]$Forcar,
    [ValidateRange(1, 30)][int]$AmostrasFirewall = 6,
    [ValidateRange(30, 480)][int]$MinutosVolta = 120,
    [switch]$AceitarLevantamentoCurto,
    [switch]$RemoverBloatware,
    [switch]$OtimizarDesempenho,
    [switch]$Rapido,
    [switch]$IncluirProvisionados,
    [switch]$SemPontoRestauracao,
    [string]$PastaSaida = "$env:ProgramData\WinSecCheck"
)

$Versao = '2.2.3'

# Codigos de saida (para Tactical RMM / tarefa agendada):
#   0 = concluido   1 = erro   2 = modo interativo sem usuario (use -Modo ... -Forcar)
$script:CodigoSaida = 0

# Executando como SYSTEM (Tactical RMM, tarefa agendada): sem usuario para responder perguntas
$script:ComoSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')

# 1 = estacao, 2 = controlador de dominio, 3 = servidor
$script:TipoProduto = [int](Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).ProductType

# =====================================================================
#  CONFIGURACAO (ajuste conforme a politica da sua empresa)
# =====================================================================
$Config = @{
    DiasMaxAssinaturaDefender = 3
    DiasMaxSemAtualizacao     = 45
    DiasMaxSemVarredura       = 7
    PercentualMinDisco        = 15
    DiasArquivosTemp          = 7
    MaxAdminsLocais           = 2
    DiasMaxUptime             = 14
    # Desempenho
    PercentualMaxCPU          = 70     # media de CPU durante a medicao
    PercentualMaxRAM          = 85     # memoria em uso
    LatenciaMaxDiscoMs        = 25     # tempo medio por operacao de disco
    SegundosMaxBoot           = 90     # tempo de inicializacao (ate a area de trabalho pronta)
    MaxItensInicializacao     = 8
    DesgasteMaxSSD            = 80     # % de vida util consumida
    TempMaxSSD                = 70     # graus Celsius (SSD/NVMe trabalham normalmente ate ~70 C)
    TempMaxHDD                = 55     # graus Celsius (disco mecanico)
    CargaCPUVarredura         = 30     # % maxima de CPU nas varreduras agendadas do Defender
    LimiteDescartaveisGB      = 1      # alerta acima disso em temporarios/caches
    SegundosMedicao           = 180    # medicao em repouso (5 s com -Rapido)
}

# Agentes de suporte: aparecem a parte na medicao. NUNCA sao desligados pelo WinSecCheck.
$AgentesSuporte = @(
    @{ Nome = 'Tactical (tacticalrmm)'; Processos = @('tacticalrmm') }
    @{ Nome = 'MeshAgent';              Processos = @('MeshAgent') }
    @{ Nome = 'Wazuh';                  Processos = @('wazuh-agent', 'ossec-agent') }
    @{ Nome = 'GLPI-Agent';             Processos = @('glpi-agent'); Caminho = '*\GLPI-Agent\*' }
    @{ Nome = 'AnyDesk';                Processos = @('AnyDesk') }
    @{ Nome = 'DWService';              Processos = @('dwagsvc', 'dwagent', 'DWAgentMon') }
)

# Programas de inicializacao que NUNCA sao desativados (seguranca, drivers, acesso remoto oficial)
$InicializacaoEssencial = @(
    '*SecurityHealth*', '*Defender*', '*MsMpEng*', '*Kaspersky*', '*avp*', '*ESET*', '*egui*',
    '*Bitdefender*', '*Sophos*', '*Avast*', '*AVG*', '*Norton*', '*Trend Micro*', '*SentinelOne*',
    '*CrowdStrike*', '*Malwarebytes*', '*Realtek*', '*RtkAud*', '*igfx*', '*Intel*', '*NVIDIA*',
    '*AMD*', '*Radeon*', '*Synaptics*', '*ETD*', '*Elan*', '*Waves*', '*Dolby*', '*ctfmon*',
    '*AnyDesk*', '*TeamViewer*', '*RustDesk*', '*VPN*', '*FortiClient*', '*OneDrive*', '*VMware*',
    # Agentes de monitoramento e gestao da Lions
    '*wazuh*', '*ossec*', '*tacticalrmm*', '*Tactical RMM*', '*tacticalagent*', '*MeshAgent*', '*MeshCentral*', '*GLPI*',
    # Acesso remoto, VPN corporativa e backup
    '*GlobalProtect*', '*AnyConnect*', '*OpenVPN*', '*WireGuard*', '*Veeam*', '*Acronis*', '*Backup*',
    # Ferramentas de trabalho
    '*MSTeams*', '*ms-teams*', '*Outlook*'
)

# Programas comuns que podem ser desativados na inicializacao sem prejuizo (abrem quando o usuario usar)
$InicializacaoDispensavel = @(
    '*Spotify*', '*Discord*', '*Steam*', '*EpicGames*', '*Skype*', '*CCleaner*', '*iTunesHelper*',
    '*AdobeGCInvoker*', '*Adobe Creative Cloud*', '*AdobeAAMUpdater*', '*Ccleaner*', '*uTorrent*',
    '*BitTorrent*', '*Opera*Assistant*', '*MicrosoftEdgeAutoLaunch*', '*GoogleChromeAutoLaunch*',
    '*Cortana*', '*Lync*', '*WhatsApp*', '*Telegram*', '*Zoom*', '*Dropbox*Update*'
)

# GUIDs dos planos de energia padrao do Windows
$GuidEconomia       = 'a1841308-3541-4fab-bc81-f71556f20b4a'
$GuidEquilibrado    = '381b4222-f694-41f0-9685-ff5bb260df2e'
$GuidAltoDesempenho = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'

# Correcoes que pertencem ao escopo de desempenho
$IdsDesempenho = @('PlanoEnergia', 'EfeitosVisuais', 'Inicializacao', 'OtimizarDisco', 'DefenderCPU', 'Pagefile', 'LimpezaTemp', 'PoliticasMemoria', 'ServicosFundo')

# Apps da Store considerados indesejados (aceita curingas)
$BloatwareAppx = @(
    'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.BingSearch',
    'Microsoft.GetHelp', 'Microsoft.Getstarted', 'Microsoft.MicrosoftOfficeHub',
    'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.People', 'Microsoft.SkypeApp',
    'Microsoft.WindowsFeedbackHub', 'Microsoft.WindowsMaps', 'Microsoft.MixedReality.Portal',
    'Microsoft.ZuneVideo', 'Microsoft.549981C3F5F10',
    'Microsoft.XboxApp', 'Microsoft.XboxGamingOverlay', 'Microsoft.XboxGameOverlay',
    'Microsoft.XboxSpeechToTextOverlay', 'Microsoft.GamingApp',
    'Microsoft.PowerAutomateDesktop', 'Microsoft.3DBuilder', 'Microsoft.Windows.DevHome',
    'Microsoft.Microsoft3DViewer', 'Microsoft.Print3D', 'Microsoft.OneConnect',
    'MicrosoftTeams', 'Clipchamp.Clipchamp', 'MicrosoftCorporationII.MicrosoftFamily',
    'king.com.*', '*CandyCrush*', 'SpotifyAB.SpotifyMusic', 'Disney.*', 'Facebook.*',
    '*TikTok*', '*Instagram*', 'AmazonVideo.PrimeVideo', '*Netflix*', '*Twitter*',
    'BytedancePte.Ltd.TikTok', '*McAfee*', '*Duolingo*', '*HiddenCity*', '*MarchofEmpires*',
    'Microsoft.Copilot', 'MicrosoftWindows.Client.WebExperience'
)

# Apps que NUNCA devem ser removidos (protecao contra erro na lista acima)
$AppxProtegidos = @(
    'Microsoft.WindowsStore', 'Microsoft.StorePurchaseApp', 'Microsoft.DesktopAppInstaller',
    'Microsoft.WindowsCalculator', 'Microsoft.Windows.Photos', 'Microsoft.WindowsNotepad',
    'Microsoft.WindowsTerminal', 'Microsoft.SecHealthUI', 'Microsoft.VCLibs*', 'Microsoft.NET*',
    'Microsoft.UI.Xaml*', 'Microsoft.WindowsAppRuntime*', 'Microsoft.Paint', 'Microsoft.ScreenSketch',
    'Microsoft.XboxIdentityProvider', 'Microsoft.HEIFImageExtension', 'Microsoft.WebMediaExtensions',
    # Uso corporativo e suporte (geram chamado se removidos)
    'MSTeams', 'Microsoft.OutlookForWindows', 'Microsoft.Office.*', 'MicrosoftCorporationII.QuickAssist',
    'Microsoft.ZuneMusic', 'Microsoft.Todos', 'Microsoft.WindowsCamera', 'Microsoft.WindowsAlarms',
    'Microsoft.WindowsSoundRecorder', 'Microsoft.Xbox.TCUI', 'Microsoft.*ImageExtension*', 'Microsoft.*VideoExtension*'
)

# Politicas que reduzem processos em segundo plano (RAM). Reversiveis pelo -Modo Desfazer.
$PoliticasMemoria = @(
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'; Nome = 'StartupBoostEnabled'; Valor = 0; Desc = 'Edge: Startup Boost desligado (processos ficam na memoria com o Edge fechado)' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'; Nome = 'BackgroundModeEnabled'; Valor = 0; Desc = 'Edge: nao continua rodando depois de fechado' }
    # Opcional: no Windows 11 recente o driver UCPD da Microsoft bloqueia esta gravacao (nao contornamos);
    # o painel de Widgets e removido junto com os apps indesejados.
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh'; Nome = 'AllowNewsAndInterests'; Valor = 0; Desc = 'Widgets/Noticias desligados'; Opcional = $true }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'; Nome = 'DisableAIDataAnalysis'; Valor = 1; Desc = 'Recall: captura de tela desligada' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Nome = 'DisableConsumerAccountStateContent'; Valor = 1; Desc = 'Sem conteudo promocional da conta' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Nome = 'DisableWindowsConsumerFeatures'; Valor = 1; Desc = 'Sem instalacao automatica de apps promovidos' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Nome = 'EnableActivityFeed'; Valor = 0; Desc = 'Historico de atividades desligado' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Nome = 'PublishUserActivities'; Valor = 0; Desc = 'Atividades do usuario nao publicadas' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Nome = 'UploadUserActivities'; Valor = 0; Desc = 'Atividades do usuario nao enviadas' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo'; Nome = 'DisabledByGroupPolicy'; Valor = 1; Desc = 'ID de anuncios desligado' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'; Nome = 'DisableSearchBoxSuggestions'; Valor = 1; Desc = 'Busca do Iniciar sem resultados da web' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR'; Nome = 'AllowGameDVR'; Valor = 0; Desc = 'Gravacao em segundo plano do Game Bar desligada' }
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Nome = 'AllowTelemetry'; Valor = 1; Desc = 'Telemetria no minimo permitido' }
    # 0 = HTTP sem compartilhar com outros PCs. NUNCA 100 (a Microsoft avisa que causa falhas de download)
    @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'; Nome = 'DODownloadMode'; Valor = 0; Desc = 'Atualizacoes sem envio para outros PCs (Windows Update continua normal)' }
)

# Servicos de fundo desativados pela otimizacao (com Desfazer). NUNCA: Defender, Windows Update,
# firewall, BFE, indexacao (busca do Outlook) nem agentes de suporte.
$ServicosFundo = @(
    @{ Nome = 'DiagTrack' }               # telemetria (Experiencias do Usuario Conectado)
    @{ Nome = 'SysMain'; SoHDD = $true }  # so atrapalha em disco mecanico
)

# Tarefas de telemetria desativadas (se existirem). A 'Microsoft Compatibility Appraiser' fica de
# fora: o Windows Update usa os dados dela para liberar atualizacoes de versao.
$TarefasFundo = @(
    @{ Caminho = '\Microsoft\Windows\Application Experience\'; Nome = 'ProgramDataUpdater' }
    @{ Caminho = '\Microsoft\Windows\Customer Experience Improvement Program\'; Nome = 'Consolidator' }
    @{ Caminho = '\Microsoft\Windows\Customer Experience Improvement Program\'; Nome = 'UsbCeip' }
)

# Programas Win32 que merecem revisao manual (nao sao removidos automaticamente)
$Win32Suspeitos = @(
    '*McAfee*', '*WildTangent*', '*Booking.com*', '*Toolbar*', '*Driver Booster*',
    '*Driver Easy*', '*Driver Support*', '*PC Optimizer*', '*Reimage*', '*Restoro*',
    '*Segurazo*', '*SAntivirus*', '*WebDiscover*', '*Wave Browser*', '*OneLaunch*',
    '*Shift Browser*', '*ByteFence*', '*Advanced SystemCare*', '*MyPC Backup*'
)

# Servicos que precisam estar rodando
$ServicosCriticos = @('WinDefend', 'mpssvc', 'BFE', 'EventLog', 'wscsvc', 'CryptSvc')

# =====================================================================
#  INFRAESTRUTURA
# =====================================================================
$script:Resultados = New-Object System.Collections.Generic.List[object]
$script:Acoes      = New-Object System.Collections.Generic.List[object]
$Carimbo = Get-Date -Format 'yyyyMMdd_HHmmss'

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

# Protege a pasta de saida quando ela e do WinSecCheck (padrao em ProgramData) ou foi criada agora.
# Pasta que ja existia em outro lugar (ex.: -PastaSaida C:\ por engano) nao tem as permissoes alteradas.
function Initialize-PastaSaida([string]$Caminho) {
    $cheio = [IO.Path]::GetFullPath($Caminho).TrimEnd('\')
    $nossa = [IO.Path]::GetFullPath((Join-Path $env:ProgramData 'WinSecCheck')).TrimEnd('\')
    $dentroDaNossa = ($cheio -eq $nossa) -or $cheio.StartsWith("$nossa\", [StringComparison]::OrdinalIgnoreCase)
    if ($dentroDaNossa -or -not (Test-Path -LiteralPath $cheio)) {
        Protect-Pasta $cheio @('desfazer_*.json', 'levantamento-firewall.json', 'firewall-ativado.json', 'medicao-repouso.json')
    } else {
        New-Item -ItemType Directory -Path $cheio -Force | Out-Null
        Write-Warning "Pasta de saida '$cheio' ja existia fora de $nossa : permissoes NAO alteradas. Registros de desfazer nela nao ficam protegidos."
    }
}
Initialize-PastaSaida $PastaSaida
$ArquivoLog = Join-Path $PastaSaida "log_$Carimbo.txt"

if ($PSVersionTable.PSEdition -eq 'Core') {
    Write-Warning 'Recomendado executar no Windows PowerShell 5.1 (powershell.exe). Modulos Appx/Defender podem falhar no PowerShell 7.'
}

function Write-Etapa([string]$Texto) {
    Write-Host "`n=== $Texto ===" -ForegroundColor Cyan
}

# O Tactical perde letras acentuadas conforme a codificacao do console. O texto do proprio
# script ja e ASCII; nomes vindos do Windows (servicos, atualizacoes) saem sem acento no
# console. O relatorio HTML/CSV guarda o texto original.
function ConvertTo-TextoConsole([string]$Texto) {
    if (-not $Texto) { return $Texto }
    $decomposto = $Texto.Normalize([Text.NormalizationForm]::FormD)
    $sb = New-Object Text.StringBuilder
    foreach ($c in $decomposto.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -eq [Globalization.UnicodeCategory]::NonSpacingMark) { continue }
        if ([int]$c -lt 128) { [void]$sb.Append($c) } else { [void]$sb.Append('?') }
    }
    return $sb.ToString()
}

function Add-Resultado {
    param(
        [string]$Categoria,
        [string]$Item,
        [ValidateSet('OK', 'Info', 'Alerta', 'Critico')][string]$Status,
        [string]$Detalhe,
        [string]$Correcao = ''
    )
    $script:Resultados.Add([pscustomobject]@{
        Categoria = $Categoria; Item = $Item; Status = $Status
        Detalhe = $Detalhe; Correcao = $Correcao
    })
    $cor = @{ OK = 'Green'; Info = 'Gray'; Alerta = 'Yellow'; Critico = 'Red' }[$Status]
    Write-Host (ConvertTo-TextoConsole ("  [{0,-7}] {1}: {2}" -f $Status, $Item, $Detalhe)) -ForegroundColor $cor
}

function Add-Acao([string]$Acao, [string]$Resultado) {
    $script:Acoes.Add([pscustomobject]@{ Hora = (Get-Date -Format 'HH:mm:ss'); Acao = $Acao; Resultado = $Resultado })
}

function Confirmar([string]$Mensagem) {
    if ($Forcar) { return $true }
    if ($script:ComoSystem) {
        # Sem usuario para responder: nao altera nada que dependa de confirmacao
        Write-Host "  [SEM CONFIRMACAO] $Mensagem -> Nao (executando como SYSTEM sem -Forcar)" -ForegroundColor DarkYellow
        return $false
    }
    $r = Read-Host "$Mensagem [S/N]"
    return ($r -match '^(s|sim|y|yes)$')
}

# Get-WinEvent lanca erro que o -ErrorAction nao segura quando o log esta desativado ou
# inacessivel ("The parameter is incorrect"). Sem eventos = lista vazia, nunca interrompe.
function Get-EventosSeguro([hashtable]$Filtro) {
    try { return @(Get-WinEvent -FilterHashtable $Filtro -ErrorAction Stop) }
    catch { return @() }
}

function Get-RegValor([string]$Caminho, [string]$Nome) {
    try { return (Get-ItemProperty -Path $Caminho -Name $Nome -ErrorAction Stop).$Nome } catch { return $null }
}

function Set-RegValor([string]$Caminho, [string]$Nome, $Valor, [string]$Tipo = 'DWord') {
    if (-not (Test-Path $Caminho)) { New-Item -Path $Caminho -Force | Out-Null }
    New-ItemProperty -Path $Caminho -Name $Nome -Value $Valor -PropertyType $Tipo -Force | Out-Null
}

# ---- Perfis de usuario carregados (HKEY_USERS) ----
# Como SYSTEM (Tactical RMM) ou elevado com outra conta de administrador, o HKCU NAO e o do
# usuario do computador. Por isso inicializacao, programas por usuario e efeitos visuais
# sao lidos e alterados em cada perfil carregado em HKEY_USERS.
if (-not (Get-PSDrive -Name HKU -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS | Out-Null
}

function Get-PerfisCarregados {
    $perfis = foreach ($k in Get-ChildItem 'HKU:\' -ErrorAction SilentlyContinue) {
        $sid = $k.PSChildName
        if ($sid -notmatch '^S-1-5-21-[\d-]+$') { continue }   # ignora SYSTEM, servicos e *_Classes
        $caminhoPerfil = Get-RegValor "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" 'ProfileImagePath'
        $nome = if ($caminhoPerfil) { Split-Path $caminhoPerfil -Leaf } else { $sid }
        [pscustomobject]@{ Sid = $sid; Raiz = "HKU:\$sid"; Nome = $nome; PastaPerfil = $caminhoPerfil }
    }
    if (-not $perfis -and -not $script:ComoSystem) {
        # Sem hives em HKU (incomum): usa o usuario atual
        $perfis = [pscustomobject]@{ Sid = ''; Raiz = 'HKCU:'; Nome = $env:USERNAME; PastaPerfil = $env:USERPROFILE }
    }
    return @($perfis)
}

# ---- Registro de desfazer: toda otimizacao de desempenho guarda o valor original ----
$script:Desfazer = New-Object System.Collections.Generic.List[object]

function Set-RegValorComBackup([string]$Caminho, [string]$Nome, $Valor, [string]$Tipo = 'DWord') {
    $jaGuardado = $script:Desfazer | Where-Object { $_.Tipo -eq 'Registro' -and $_.Caminho -eq $Caminho -and $_.Nome -eq $Nome }
    if (-not $jaGuardado) {
        $existia = $false; $orig = $null; $tipoOrig = $Tipo
        $k = Get-Item -LiteralPath $Caminho -ErrorAction SilentlyContinue
        if ($k -and ($k.GetValueNames() -contains $Nome)) {
            $existia  = $true
            $orig     = $k.GetValue($Nome, $null, 'DoNotExpandEnvironmentNames')
            $tipoOrig = "$($k.GetValueKind($Nome))"
        }
        if ($orig -is [byte[]]) { $orig = [Convert]::ToBase64String($orig) }
        Set-RegValor $Caminho $Nome $Valor $Tipo   # se falhar, nada e registrado para o Desfazer
        $script:Desfazer.Add([pscustomobject]@{ Tipo = 'Registro'; Caminho = $Caminho; Nome = $Nome; Existia = $existia; Valor = $orig; TipoValor = $tipoOrig })
        return
    }
    Set-RegValor $Caminho $Nome $Valor $Tipo
}

function Save-Desfazer {
    if ($script:Desfazer.Count -eq 0) { return }
    $arq = Join-Path $PastaSaida "desfazer_$Carimbo.json"
    ConvertTo-Json -InputObject @($script:Desfazer.ToArray()) -Depth 4 | Out-File -FilePath $arq -Encoding utf8
    Set-DonoAdministradores $arq   # vale para qualquer administrador ou SYSTEM que desfizer depois
    Write-Host "  Alteracoes de desempenho registradas em $arq" -ForegroundColor DarkGray
    Write-Host '  Para reverter: menu "Desfazer otimizacoes" ou -Modo Desfazer' -ForegroundColor DarkGray
}

function Undo-Otimizacoes {
    Write-Etapa 'Desfazer otimizacoes de desempenho'
    # Desfaz TODOS os registros pendentes, do mais novo para o mais antigo: se a otimizacao
    # rodou duas vezes, o registro mais novo guarda valores ja otimizados e so o mais antigo
    # guarda o estado original. O nome (desfazer_AAAAMMDD_HHMMSS) da a ordem.
    $arqs = @(Get-ChildItem -Path $PastaSaida -Filter 'desfazer_*.json' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    $medicao = Join-Path $PastaSaida 'medicao-repouso.json'
    if ($arqs.Count -eq 0) {
        Remove-Item -LiteralPath $medicao -Force -ErrorAction SilentlyContinue
        Write-Host '  Nenhuma otimizacao registrada para desfazer.' -ForegroundColor Green; return
    }
    $datas = ($arqs | ForEach-Object { $_.LastWriteTime.ToString('dd/MM/yyyy HH:mm') }) -join ', '
    if (-not (Confirmar "Desfazer $($arqs.Count) execucao(oes) de otimizacao ($datas) e voltar ao estado original?")) { return }
    Remove-Item -LiteralPath $medicao -Force -ErrorAction SilentlyContinue

    foreach ($arq in $arqs) {
        Write-Host "  Registro $($arq.Name):" -ForegroundColor Gray
        # No PowerShell 5.1 o ConvertFrom-Json devolve a lista inteira como UM objeto; o ForEach-Object a desmonta
        $itens = @(Get-Content -LiteralPath $arq.FullName -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        [array]::Reverse($itens)
        foreach ($d in $itens) {
            try {
                switch ($d.Tipo) {
                    'Registro' {
                        if ($d.Existia) {
                            $v = $d.Valor
                            switch ($d.TipoValor) {
                                'Binary'      { $v = [Convert]::FromBase64String([string]$v) }
                                'MultiString' { $v = [string[]]@($v) }
                                'DWord'       { $v = [int]$v }
                                'QWord'       { $v = [long]$v }
                            }
                            Set-RegValor $d.Caminho $d.Nome $v $d.TipoValor
                        } else {
                            Remove-ItemProperty -LiteralPath $d.Caminho -Name $d.Nome -ErrorAction SilentlyContinue
                        }
                        $desc = "$($d.Caminho)\$($d.Nome)"
                    }
                    'PlanoEnergia' { powercfg /setactive $d.Valor | Out-Null; $desc = 'Plano de energia' }
                    'Defender'     { Set-MpPreference -ScanAvgCPULoadFactor ([int]$d.Valor) -ErrorAction Stop; $desc = 'Carga de CPU do Defender' }
                    'Tarefa'       { Disable-ScheduledTask -TaskPath $d.Caminho -TaskName $d.Nome -ErrorAction Stop | Out-Null; $desc = "Tarefa $($d.Nome)" }
                    'Pagefile'     { $desc = 'Arquivo de paginacao (mantido automatico: e o recomendado)' }
                    'Servico' {
                        if (@($ServicosFundo | ForEach-Object { $_.Nome }) -notcontains $d.Nome) { throw "servico fora da lista do WinSecCheck: $($d.Nome)" }
                        if ($d.Valor -notin 'auto', 'delayed-auto', 'demand') { throw "modo invalido: $($d.Valor)" }
                        $saidaSc = & sc.exe config $d.Nome start= $d.Valor 2>&1
                        if ($LASTEXITCODE -ne 0) { throw "sc.exe: $saidaSc" }
                        if ($d.Rodando) { Start-Service -Name $d.Nome -ErrorAction SilentlyContinue }
                        $desc = "Servico $($d.Nome)"
                    }
                    'TarefaAtiva'  { Enable-ScheduledTask -TaskPath $d.Caminho -TaskName $d.Nome -ErrorAction Stop | Out-Null; $desc = "Tarefa $($d.Nome)" }
                    default        { $desc = $d.Tipo }
                }
                Write-Host "  [RESTAURADO] $desc" -ForegroundColor Green
                Add-Acao "Desfazer: $desc" 'Restaurado'
            } catch {
                Write-Host "  [FALHA] $($d.Tipo) $($d.Nome): $($_.Exception.Message)" -ForegroundColor Red
                Add-Acao "Desfazer: $($d.Tipo) $($d.Nome)" "Falha: $($_.Exception.Message)"
            }
        }
        Rename-Item -LiteralPath $arq.FullName -NewName ($arq.Name -replace '^desfazer_', 'desfeito_') -ErrorAction SilentlyContinue
    }
    Write-Host '  Concluido. Efeitos visuais e inicializacao voltam ao normal apos sair e entrar novamente no Windows.' -ForegroundColor Green
}

# =====================================================================
#  VERIFICACOES
# =====================================================================
# Fim do suporte do Windows 10 por edicao (datas oficiais da Microsoft, ciclo fixo das LTSC/LTSB).
# Windows 11 nao e avaliado aqui.
function Get-FimSuporteWindows([string]$Caption, [int]$Build, [string]$Edicao) {
    if ($Caption -notmatch 'Windows 10') { return $null }
    $ltsc = $Edicao -in 'EnterpriseS', 'IoTEnterpriseS', 'EnterpriseSN', 'IoTEnterpriseSK'
    if ($ltsc) {
        switch ($Build) {
            19044 { if ($Edicao -like 'IoT*') { return [datetime]'2032-01-13' } else { return [datetime]'2027-01-12' } }
            17763 { return [datetime]'2029-01-09' }
            14393 { return [datetime]'2026-10-13' }
        }
    }
    return [datetime]'2025-10-14'
}

function Get-AvaliacaoSuporte([datetime]$Fim, [datetime]$Hoje = (Get-Date)) {
    $dias = [int][math]::Floor(($Fim.Date - $Hoje.Date).TotalDays)
    $data = $Fim.ToString('dd/MM/yyyy')
    if ($dias -lt 0) { return [pscustomobject]@{ Status = 'Alerta'; Texto = "Windows 10 encerrou o suporte em $data. Migre para Windows 11 ou use ESU." } }
    if ($dias -le 180) { return [pscustomobject]@{ Status = 'Alerta'; Texto = "Suporte desta edicao termina em $data (faltam $dias dias). Planeje a migracao." } }
    return [pscustomobject]@{ Status = 'OK'; Texto = "Edicao de ciclo longo (LTSC): suporte ate $data" }
}

function Test-SistemaOperacional {
    Write-Etapa 'Sistema operacional'
    $os = Get-CimInstance Win32_OperatingSystem
    Add-Resultado 'Sistema' 'Versao' 'Info' "$($os.Caption) build $($os.BuildNumber)"
    $edicao = Get-RegValor 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'EditionID'
    $fim = Get-FimSuporteWindows $os.Caption ([int]$os.BuildNumber) $edicao
    if ($fim) {
        $av = Get-AvaliacaoSuporte $fim
        Add-Resultado 'Sistema' 'Suporte' $av.Status $av.Texto
    }
    $uptime = (Get-Date) - $os.LastBootUpTime
    if ($uptime.TotalDays -gt $Config.DiasMaxUptime) {
        Add-Resultado 'Sistema' 'Tempo ligado' 'Alerta' ("{0:N0} dias sem reiniciar. Reinicie para aplicar atualizacoes." -f $uptime.TotalDays)
    } else {
        Add-Resultado 'Sistema' 'Tempo ligado' 'OK' ("{0:N1} dias" -f $uptime.TotalDays)
    }
}

function Test-Antivirus {
    Write-Etapa 'Antivirus / Microsoft Defender'
    $outrosAV = @()
    try {
        $av = Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop
        $outrosAV = @($av | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' })
        foreach ($a in $av) { Add-Resultado 'Antivirus' 'Produto registrado' 'Info' $a.displayName }
        if ($outrosAV.Count -gt 1) {
            Add-Resultado 'Antivirus' 'Multiplos antivirus' 'Alerta' 'Mais de um antivirus de terceiros instalado: conflitos e lentidao.'
        }
    } catch {
        Add-Resultado 'Antivirus' 'Security Center' 'Info' 'SecurityCenter2 indisponivel (normal em Windows Server).'
    }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
    } catch {
        if ($outrosAV.Count -eq 0) { Add-Resultado 'Antivirus' 'Defender' 'Critico' 'Defender inacessivel e nenhum outro antivirus encontrado.' }
        return
    }

    if ($mp.RealTimeProtectionEnabled) {
        Add-Resultado 'Antivirus' 'Protecao em tempo real' 'OK' 'Ativa'
    } elseif ($outrosAV.Count -gt 0) {
        Add-Resultado 'Antivirus' 'Protecao em tempo real' 'Info' 'Defender passivo (outro antivirus ativo).'
        return
    } else {
        Add-Resultado 'Antivirus' 'Protecao em tempo real' 'Critico' 'DESATIVADA' 'DefenderTempoReal'
    }

    if ($mp.AntivirusSignatureAge -gt $Config.DiasMaxAssinaturaDefender) {
        Add-Resultado 'Antivirus' 'Assinaturas' 'Alerta' "Desatualizadas ha $($mp.AntivirusSignatureAge) dias" 'DefenderAssinaturas'
    } else {
        Add-Resultado 'Antivirus' 'Assinaturas' 'OK' "Atualizadas ($($mp.AntivirusSignatureVersion))"
    }

    if ($mp.IsTamperProtected) {
        Add-Resultado 'Antivirus' 'Protecao contra violacao' 'OK' 'Ativa'
    } else {
        Add-Resultado 'Antivirus' 'Protecao contra violacao' 'Alerta' 'Desativada. Ative manualmente em Seguranca do Windows (nao pode ser feito por script).'
    }

    $ultima = $mp.QuickScanEndTime
    if (-not $ultima -or $ultima -lt (Get-Date).AddDays(-$Config.DiasMaxSemVarredura)) {
        Add-Resultado 'Antivirus' 'Ultima varredura' 'Alerta' "Nenhuma varredura nos ultimos $($Config.DiasMaxSemVarredura) dias" 'DefenderVarredura'
    } else {
        Add-Resultado 'Antivirus' 'Ultima varredura' 'OK' $ultima.ToString('dd/MM/yyyy HH:mm')
    }

    $ameacas = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) })
    if ($ameacas.Count -gt 0) {
        $nomes = ($ameacas | ForEach-Object { (Get-MpThreat -ThreatID $_.ThreatID -ErrorAction SilentlyContinue).ThreatName } | Select-Object -Unique) -join ', '
        Add-Resultado 'Antivirus' 'Ameacas (30 dias)' 'Alerta' "$($ameacas.Count) deteccao(oes): $nomes"
    } else {
        Add-Resultado 'Antivirus' 'Ameacas (30 dias)' 'OK' 'Nenhuma'
    }

    $pref = Get-MpPreference
    $exclusoes = @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension) | Where-Object { $_ }
    if ($exclusoes.Count -gt 0) {
        Add-Resultado 'Antivirus' 'Exclusoes do Defender' 'Alerta' ("Revise (malware costuma criar exclusoes): " + ($exclusoes -join '; '))
    } else {
        Add-Resultado 'Antivirus' 'Exclusoes do Defender' 'OK' 'Nenhuma'
    }

    if ($pref.PUAProtection -ne 1) {
        Add-Resultado 'Antivirus' 'Bloqueio de apps indesejados (PUA)' 'Alerta' 'Desativado' 'DefenderPUA'
    } else {
        Add-Resultado 'Antivirus' 'Bloqueio de apps indesejados (PUA)' 'OK' 'Ativo'
    }
}

function Test-Firewall {
    Write-Etapa 'Firewall'
    foreach ($p in Get-NetFirewallProfile) {
        if ("$($p.Enabled)" -eq 'True') {
            Add-Resultado 'Firewall' "Perfil $($p.Name)" 'OK' 'Ativo'
        } else {
            Add-Resultado 'Firewall' "Perfil $($p.Name)" 'Critico' 'DESATIVADO: faca o levantamento (-Modo Firewall) antes de ligar (-Modo FirewallAtivar)' 'Firewall'
        }
    }
}

function Test-Atualizacoes {
    Write-Etapa 'Windows Update'
    try {
        $ultimo = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($ultimo) {
            $dias = ((Get-Date) - $ultimo.InstalledOn).Days
            $st = if ($dias -gt $Config.DiasMaxSemAtualizacao) { 'Alerta' } else { 'OK' }
            Add-Resultado 'Atualizacoes' 'Ultima atualizacao' $st "$($ultimo.HotFixID) ha $dias dias"
        }
    } catch {}

    if ($Rapido) {
        Add-Resultado 'Atualizacoes' 'Pendentes' 'Info' 'Consulta ao Windows Update ignorada (-Rapido).'
    } else {
        Write-Host '  Pesquisando atualizacoes pendentes (pode levar alguns minutos)...' -ForegroundColor DarkGray
        try {
            $sessao = New-Object -ComObject Microsoft.Update.Session
            $res = $sessao.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $n = $res.Updates.Count
            if ($n -gt 0) {
                $titulos = @(); foreach ($u in $res.Updates) { $titulos += $u.Title }
                Add-Resultado 'Atualizacoes' 'Pendentes' 'Alerta' "$n pendente(s): $(($titulos | Select-Object -First 3) -join ' | ')" 'WindowsUpdate'
            } else {
                Add-Resultado 'Atualizacoes' 'Pendentes' 'OK' 'Sistema atualizado'
            }
        } catch {
            Add-Resultado 'Atualizacoes' 'Pendentes' 'Info' "Nao foi possivel consultar: $($_.Exception.Message)"
        }
    }

    $reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
              (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
              ($null -ne (Get-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'))
    if ($reboot) { Add-Resultado 'Atualizacoes' 'Reinicializacao' 'Alerta' 'Reinicializacao pendente' }
}

function Test-ConfiguracoesSeguranca {
    Write-Etapa 'Configuracoes de seguranca'

    # UAC
    $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lua = Get-RegValor $pol 'EnableLUA'
    $cp  = Get-RegValor $pol 'ConsentPromptBehaviorAdmin'
    if ($lua -ne 1)      { Add-Resultado 'Seguranca' 'UAC' 'Critico' 'Controle de Conta de Usuario desativado' 'UAC' }
    elseif ($cp -eq 0)   { Add-Resultado 'Seguranca' 'UAC' 'Alerta' 'UAC eleva privilegios sem perguntar' 'UAC' }
    else                 { Add-Resultado 'Seguranca' 'UAC' 'OK' 'Ativo' }

    # SMBv1
    try {
        $smb1 = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State
        if ($smb1 -eq 'Enabled') { Add-Resultado 'Seguranca' 'SMBv1' 'Critico' 'Habilitado (vetor do WannaCry)' 'SMB1' }
        else { Add-Resultado 'Seguranca' 'SMBv1' 'OK' 'Desabilitado' }
    } catch {}

    # PowerShell 2.0
    try {
        $ps2 = (Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop).State
        if ($ps2 -eq 'Enabled') { Add-Resultado 'Seguranca' 'PowerShell 2.0' 'Alerta' 'Habilitado (permite burlar logs e AMSI)' 'PSv2' }
        else { Add-Resultado 'Seguranca' 'PowerShell 2.0' 'OK' 'Desabilitado' }
    } catch {}

    # Conta Convidado (SID -501, independe do idioma)
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
    if ($guest -and $guest.Enabled) { Add-Resultado 'Contas' 'Convidado' 'Critico' 'Conta Convidado habilitada' 'Convidado' }
    else { Add-Resultado 'Contas' 'Convidado' 'OK' 'Desabilitada' }

    # Contas sem senha
    $semSenha = @(Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
    if ($semSenha.Count -gt 0) { Add-Resultado 'Contas' 'Contas sem senha obrigatoria' 'Critico' (($semSenha.Name) -join ', ') }
    else { Add-Resultado 'Contas' 'Contas sem senha obrigatoria' 'OK' 'Nenhuma' }

    # Administradores locais
    try {
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object -ExpandProperty Name)
    } catch {
        $nomeGrupo = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[1]
        $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$nomeGrupo,group"
        $admins = @($grp.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    }
    $st = if ($admins.Count -gt $Config.MaxAdminsLocais) { 'Alerta' } else { 'OK' }
    Add-Resultado 'Contas' 'Administradores locais' $st "$($admins.Count): $($admins -join ', ')"

    # AutoRun
    if ((Get-RegValor 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -ne 255) {
        Add-Resultado 'Seguranca' 'AutoRun/AutoPlay' 'Alerta' 'Habilitado para midias removiveis' 'AutoRun'
    } else { Add-Resultado 'Seguranca' 'AutoRun/AutoPlay' 'OK' 'Desabilitado' }

    # RDP
    $rdpOff = Get-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($rdpOff -eq 0) {
        $nla = Get-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
        if ($nla -ne 1) { Add-Resultado 'Seguranca' 'Area de Trabalho Remota' 'Critico' 'RDP habilitado SEM NLA' 'RDPNLA' }
        else { Add-Resultado 'Seguranca' 'Area de Trabalho Remota' 'Info' 'RDP habilitado com NLA. Desative se nao usar.' }
    } else { Add-Resultado 'Seguranca' 'Area de Trabalho Remota' 'OK' 'Desabilitada' }

    # WDigest (senhas em texto puro na memoria)
    if ((Get-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) {
        Add-Resultado 'Seguranca' 'WDigest' 'Critico' 'Senhas armazenadas em texto puro na memoria' 'WDigest'
    } else { Add-Resultado 'Seguranca' 'WDigest' 'OK' 'Desativado' }

    # Protecao LSA
    $ppl = Get-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    if ($ppl -in 1, 2) { Add-Resultado 'Seguranca' 'Protecao LSA' 'OK' 'Ativa' }
    else { Add-Resultado 'Seguranca' 'Protecao LSA' 'Info' 'Inativa. Avalie ativar (testar drivers antes).' }

    # Secure Boot / TPM / BitLocker
    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { Add-Resultado 'Hardware' 'Secure Boot' 'OK' 'Ativo' }
        else { Add-Resultado 'Hardware' 'Secure Boot' 'Alerta' 'Desativado na UEFI (ativar no setup da placa-mae)' }
    } catch { Add-Resultado 'Hardware' 'Secure Boot' 'Info' 'Nao suportado (BIOS legado)' }

    try {
        $tpm = Get-Tpm -ErrorAction Stop
        if ($tpm.TpmPresent -and $tpm.TpmReady) { Add-Resultado 'Hardware' 'TPM' 'OK' 'Presente e pronto' }
        else { Add-Resultado 'Hardware' 'TPM' 'Alerta' 'Ausente ou nao inicializado' }
    } catch {}

    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        if ("$($bl.ProtectionStatus)" -eq 'On') { Add-Resultado 'Hardware' 'BitLocker' 'OK' "Ativo em $env:SystemDrive" }
        else { Add-Resultado 'Hardware' 'BitLocker' 'Alerta' "Disco $env:SystemDrive sem criptografia (ative manualmente e guarde a chave)" }
    } catch { Add-Resultado 'Hardware' 'BitLocker' 'Info' 'Nao disponivel nesta edicao' }
}

function Test-SaudeSistema {
    Write-Etapa 'Saude do sistema'

    foreach ($d in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') {
        if (-not $d.Size) { continue }
        $pct = [math]::Round(($d.FreeSpace / $d.Size) * 100, 1)
        $livreGB = [math]::Round($d.FreeSpace / 1GB, 1)
        if ($pct -lt $Config.PercentualMinDisco) {
            Add-Resultado 'Saude' "Disco $($d.DeviceID)" 'Alerta' "$livreGB GB livres ($pct%)" 'LimpezaTemp'
        } else { Add-Resultado 'Saude' "Disco $($d.DeviceID)" 'OK' "$livreGB GB livres ($pct%)" }
    }

    try {
        $falhas = Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.HealthStatus -ne 'Healthy' }
        foreach ($f in $falhas) { Add-Resultado 'Saude' "Disco fisico $($f.FriendlyName)" 'Critico' "Estado: $($f.HealthStatus). Faca backup!" }
    } catch {}

    foreach ($nome in $ServicosCriticos) {
        $s = Get-Service -Name $nome -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        if ($s.Status -ne 'Running') { Add-Resultado 'Servicos' $s.DisplayName 'Critico' "Status: $($s.Status)" "Servico:$nome" }
        else { Add-Resultado 'Servicos' $s.DisplayName 'OK' 'Em execucao' }
    }

    $quedas = @(Get-EventosSeguro @{ LogName = 'System'; Id = 41; ProviderName = 'Microsoft-Windows-Kernel-Power'; StartTime = (Get-Date).AddDays(-7) })
    if ($quedas.Count -gt 0) { Add-Resultado 'Saude' 'Desligamentos inesperados (7 dias)' 'Alerta' "$($quedas.Count) ocorrencia(s): verifique energia, drivers e temperatura" }
    else { Add-Resultado 'Saude' 'Desligamentos inesperados (7 dias)' 'OK' 'Nenhum' }
    # Programas de inicializacao: analisados em detalhe em Test-Desempenho
}

# =====================================================================
#  DESEMPENHO - COLETA
# =====================================================================
function Test-Notebook {
    if (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) { return $true }
    $ch = @((Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue).ChassisTypes)
    return [bool]($ch | Where-Object { $_ -in 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 })
}

$script:CacheMidia = @{}
function Get-TipoMidia([string]$Letra) {
    $Letra = $Letra.TrimEnd(':', '\')
    if ($script:CacheMidia.ContainsKey($Letra)) { return $script:CacheMidia[$Letra] }
    $tipo = 'Desconhecido'
    try {
        $num = (Get-Partition -DriveLetter $Letra -ErrorAction Stop | Get-Disk -ErrorAction Stop).Number
        $pd = Get-PhysicalDisk -ErrorAction Stop | Where-Object { "$($_.DeviceId)" -eq "$num" } | Select-Object -First 1
        if ($pd) {
            if ("$($pd.MediaType)" -eq 'SSD' -or "$($pd.BusType)" -eq 'NVMe') { $tipo = 'SSD' }
            elseif ("$($pd.MediaType)" -eq 'HDD') { $tipo = 'HDD' }
        }
    } catch {}
    $script:CacheMidia[$Letra] = $tipo
    return $tipo
}

# Limite de temperatura por tipo de disco: SSD/NVMe aguentam mais calor que disco mecanico
function Get-LimiteTemperatura([string]$Tipo, [string]$Barramento) {
    if ($Tipo -eq 'SSD' -or $Barramento -eq 'NVMe') { return $Config.TempMaxSSD }
    return $Config.TempMaxHDD
}

# O proprio WinSecCheck (e o carregador que o chamou) nao entram na lista de maiores consumidores
function Get-IdsProprios {
    $ids = @($PID)
    $pai = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue).ParentProcessId
    if ($pai) { $ids += [int]$pai }
    return $ids
}

function Get-MedicaoDesempenho([int]$Segundos = 10) {
    # Mede CPU total, ocupacao e latencia do disco e o consumo de cada processo no periodo
    $nucleos = [Environment]::ProcessorCount
    $t0 = @{}
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
        try { $t0[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch {}
    }
    $d0 = Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction SilentlyContinue
    $inicio = Get-Date
    $cpu  = New-Object System.Collections.Generic.List[double]
    $ocup = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Segundos; $i++) {
        Start-Sleep -Seconds 1
        $c = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction SilentlyContinue
        if ($c) { $cpu.Add([double]$c.PercentProcessorTime) }
        $d = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction SilentlyContinue
        if ($d) { $ocup.Add([math]::Min(100, [math]::Max(0, 100 - [double]$d.PercentIdleTime))) }
        Write-Progress -Activity 'Medindo desempenho' -Status "$($i + 1) de $Segundos s" -PercentComplete ((($i + 1) / $Segundos) * 100)
    }
    Write-Progress -Activity 'Medindo desempenho' -Completed
    $decorrido = ((Get-Date) - $inicio).TotalMilliseconds
    $d1 = Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction SilentlyContinue

    # Latencia media = (delta de ticks / frequencia) / delta de operacoes
    $latMs = $null
    if ($d0 -and $d1 -and [double]$d1.Frequency_PerfTime -gt 0) {
        $ops = [double]$d1.AvgDisksecPerTransfer_Base - [double]$d0.AvgDisksecPerTransfer_Base
        $ticks = [double]$d1.AvgDisksecPerTransfer - [double]$d0.AvgDisksecPerTransfer
        if ($ops -gt 0 -and $ticks -ge 0) { $latMs = [math]::Round(($ticks / [double]$d1.Frequency_PerfTime) / $ops * 1000, 1) }
    }

    $proprios = @(Get-IdsProprios)
    $lista = foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
        if ($p.Id -eq 0 -or $proprios -contains $p.Id) { continue }
        $pc = 0
        if ($t0.ContainsKey($p.Id)) {
            try { $pc = ($p.TotalProcessorTime.TotalMilliseconds - $t0[$p.Id]) / ($decorrido * $nucleos) * 100 } catch {}
        }
        $cam = ''
        try { if ($p.Path) { $cam = [string]$p.Path } } catch {}
        [pscustomobject]@{ Id = $p.Id; Nome = $p.ProcessName; CPU = [double]$pc; RAM = [double]$p.WorkingSet64; Caminho = $cam }
    }
    $procs = @($lista | Group-Object Nome | ForEach-Object {
        [pscustomobject]@{
            Processo   = $_.Name
            Instancias = $_.Count
            CPU        = [math]::Round((($_.Group | Measure-Object CPU -Sum).Sum), 1)
            RAMMB      = [math]::Round((($_.Group | Measure-Object RAM -Sum).Sum) / 1MB, 0)
        }
    })

    [pscustomobject]@{
        CPU         = if ($cpu.Count) { [math]::Round(($cpu | Measure-Object -Average).Average, 0) } else { $null }
        CPUPico     = if ($cpu.Count) { ($cpu | Measure-Object -Maximum).Maximum } else { $null }
        DiscoOcup   = if ($ocup.Count) { [math]::Round(($ocup | Measure-Object -Average).Average, 0) } else { $null }
        LatenciaMs  = $latMs
        Processos   = $procs
        PorPid      = @($lista)
        RAM         = $(try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; [math]::Round((1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100, 0) } catch { $null })
    }
}

function Format-TopProcessos($Procs, [string]$Campo, [int]$Qtd = 4) {
    $top = $Procs | Sort-Object $Campo -Descending | Select-Object -First $Qtd
    $txt = foreach ($p in $top) {
        $n = if ($p.Instancias -gt 1) { "$($p.Processo) x$($p.Instancias)" } else { $p.Processo }
        if ($Campo -eq 'CPU') { "$n ($($p.CPU)%)" } else { "$n ($($p.RAMMB) MB)" }
    }
    return ($txt -join ', ')
}

# svchost separado por servico: mostra QUAL servico do Windows consome
function Get-ConsumoServicos($PorPid) {
    $svchost = @($PorPid | Where-Object { $_.Nome -eq 'svchost' })
    if ($svchost.Count -eq 0) { return }
    $servicos = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -gt 0 })
    $porPidSvc = @{}
    foreach ($sv in $servicos) {
        $k = [int]$sv.ProcessId
        if (-not $porPidSvc.ContainsKey($k)) { $porPidSvc[$k] = New-Object System.Collections.Generic.List[string] }
        $porPidSvc[$k].Add([string]$sv.Name)
    }
    $saida = foreach ($p in $svchost) {
        if (-not $porPidSvc.ContainsKey([int]$p.Id)) { continue }
        [pscustomobject]@{
            Servicos = (@($porPidSvc[[int]$p.Id] | Sort-Object) -join ', ')
            CPU      = [math]::Round([double]$p.CPU, 1)
            RAMMB    = [math]::Round([double]$p.RAM / 1MB, 0)
        }
    }
    return @($saida | Sort-Object CPU, RAMMB -Descending)
}

# Soma o consumo dos agentes de suporte da lista $AgentesSuporte
function Get-ConsumoAgentes($PorPid) {
    $partes = New-Object System.Collections.Generic.List[string]
    $cpu = 0.0; $ram = 0.0
    foreach ($a in $AgentesSuporte) {
        $procs = @($PorPid | Where-Object {
            $proc = $_
            ($a.Processos | Where-Object { $proc.Nome -eq $_ }) -or ($a.Caminho -and $proc.Caminho -and $proc.Caminho -like $a.Caminho)
        })
        if ($procs.Count -eq 0) { continue }
        $c = [math]::Round((($procs | Measure-Object CPU -Sum).Sum), 1)
        $r = [math]::Round((($procs | Measure-Object RAM -Sum).Sum) / 1MB, 0)
        $cpu += $c; $ram += $r
        $partes.Add("$($a.Nome) ($c%, $r MB)")
    }
    [pscustomobject]@{ CPU = [math]::Round($cpu, 1); RAMMB = [math]::Round($ram, 0); Nomes = ($partes -join ', ') }
}

function Add-ResultadosRepouso($Medicao) {
    $svc = @(Get-ConsumoServicos $Medicao.PorPid | Select-Object -First 4)
    if ($svc.Count) {
        $txt = ($svc | ForEach-Object { "$($_.Servicos) ($($_.CPU)%, $($_.RAMMB) MB)" }) -join '; '
        Add-Resultado 'Desempenho' 'Servicos que mais consomem' 'Info' $txt
    }
    $ag = Get-ConsumoAgentes $Medicao.PorPid
    if ($ag.Nomes) {
        Add-Resultado 'Desempenho' 'Agentes de suporte' 'Info' ("CPU $($ag.CPU)% e $($ag.RAMMB) MB no total: $($ag.Nomes). Nao sao desligados pelo WinSecCheck; agente repetido (ex.: dois acessos remotos) pode ser removido pela Lions.")
    }
}

function Save-MedicaoRepouso($Medicao) {
    $arq = Join-Path $PastaSaida 'medicao-repouso.json'
    $obj = [pscustomobject]@{ Data = (Get-Date -Format 's'); CPU = $Medicao.CPU; RAM = $Medicao.RAM }
    ConvertTo-Json -InputObject $obj | Set-Content -LiteralPath $arq -Encoding UTF8
    Set-DonoAdministradores $arq
}

function Get-ComparacaoRepouso($Medicao) {
    $arq = Join-Path $PastaSaida 'medicao-repouso.json'
    if (-not (Test-Path -LiteralPath $arq)) { return $null }
    try { $a = Get-Content -Raw -LiteralPath $arq | ConvertFrom-Json } catch { return $null }
    $quando = try { ([datetime]$a.Data).ToString('dd/MM/yyyy HH:mm') } catch { '?' }
    return "Antes da otimizacao ($quando): CPU $($a.CPU)% -> $($Medicao.CPU)% | RAM $($a.RAM)% -> $($Medicao.RAM)%"
}

function Test-InicializacaoAtiva([string]$Chave, [string]$Nome) {
    $v = Get-RegValor $Chave $Nome
    if ($v -is [byte[]] -and $v.Length -gt 0) { return -not ($v[0] -band 1) }   # 02/06 = ativo, 03/07 = desativado
    return $true
}

# Entradas que o proprio programa recria e que ja ficam desligadas por politica (nao sao alerta)
function Test-ControladoPorPolitica([string]$Nome) {
    if ($Nome -like 'MicrosoftEdgeAutoLaunch_*') {
        return ((Get-RegValor 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'StartupBoostEnabled') -eq 0)
    }
    return $false
}

function Get-ItensInicializacao {
    $raizHKLM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    $fontes = @(
        @{ Reg = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';             Aprov = "$raizHKLM\Run";   Escopo = 'Todos os usuarios' }
        @{ Reg = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Aprov = "$raizHKLM\Run32"; Escopo = 'Todos os usuarios' }
    )
    $pastas = @(
        @{ Pasta = [Environment]::GetFolderPath('CommonStartup'); Aprov = "$raizHKLM\StartupFolder"; Escopo = 'Todos os usuarios' }
    )
    foreach ($u in Get-PerfisCarregados) {
        $raizU = "$($u.Raiz)\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
        $fontes += @{ Reg = "$($u.Raiz)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; Aprov = "$raizU\Run"; Escopo = "Usuario $($u.Nome)" }
        if ($u.PastaPerfil) {
            $pastas += @{ Pasta = Join-Path $u.PastaPerfil 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; Aprov = "$raizU\StartupFolder"; Escopo = "Usuario $($u.Nome)" }
        }
    }
    $itens = New-Object System.Collections.Generic.List[object]
    foreach ($f in $fontes) {
        $k = Get-Item -LiteralPath $f.Reg -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($n in $k.GetValueNames()) {
            if (-not $n) { continue }
            $itens.Add([pscustomobject]@{ Nome = $n; Comando = [string]$k.GetValue($n); Aprovacao = $f.Aprov; Escopo = $f.Escopo })
        }
    }
    foreach ($p in $pastas) {
        if (-not $p.Pasta -or -not (Test-Path -LiteralPath $p.Pasta)) { continue }
        foreach ($a in Get-ChildItem -LiteralPath $p.Pasta -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' }) {
            $itens.Add([pscustomobject]@{ Nome = $a.Name; Comando = $a.FullName; Aprovacao = $p.Aprov; Escopo = $p.Escopo })
        }
    }

    $memPorNome = @{}
    foreach ($pr in Get-Process -ErrorAction SilentlyContinue) {
        $memPorNome[$pr.ProcessName] = [double]$memPorNome[$pr.ProcessName] + $pr.WorkingSet64
    }
    foreach ($i in $itens) {
        $exe = ''
        if ($i.Comando -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
        elseif ($i.Comando -match '^\s*(.+?\.(exe|lnk|bat|cmd))\b') { $exe = $Matches[1] }
        else { $exe = ($i.Comando -split '\s')[0] }
        $base = [IO.Path]::GetFileNameWithoutExtension($exe)
        $alvo = "$($i.Nome) $($i.Comando)"
        $mem = if ($base -and $memPorNome.ContainsKey($base)) { [math]::Round($memPorNome[$base] / 1MB, 0) } else { $null }
        $i | Add-Member -NotePropertyName Ativo       -NotePropertyValue ((Test-InicializacaoAtiva $i.Aprovacao $i.Nome) -and -not (Test-ControladoPorPolitica $i.Nome))
        $i | Add-Member -NotePropertyName Essencial   -NotePropertyValue ([bool]($InicializacaoEssencial | Where-Object { $alvo -like $_ }))
        $i | Add-Member -NotePropertyName Dispensavel -NotePropertyValue ([bool]($InicializacaoDispensavel | Where-Object { $alvo -like $_ }))
        $i | Add-Member -NotePropertyName MemoriaMB   -NotePropertyValue $mem
    }
    return $itens.ToArray()
}

function Get-AlvosLimpeza {
    # Cada alvo: pasta, filtro, se apaga so arquivos antigos e se e recursivo
    $alvos = New-Object System.Collections.Generic.List[object]
    $add = {
        param([string]$Nome, [string]$Pasta, [bool]$SoAntigos, [string]$Filtro = '*', [bool]$Recursivo = $true)
        foreach ($r in @(Resolve-Path -Path $Pasta -ErrorAction SilentlyContinue)) {
            $alvos.Add([pscustomobject]@{ Nome = $Nome; Pasta = $r.ProviderPath; SoAntigos = $SoAntigos; Filtro = $Filtro; Recursivo = $Recursivo })
        }
    }
    & $add 'Temporarios do Windows'           "$env:windir\Temp" $true
    & $add 'Despejos de memoria'              "$env:windir\Minidump" $false
    & $add 'Despejos de memoria'              "$env:windir\LiveKernelReports" $false '*.dmp'
    & $add 'Despejos de memoria'              "$env:windir" $false 'MEMORY.DMP' $false
    & $add 'Relatorios de erro do Windows'    "$env:ProgramData\Microsoft\Windows\WER\ReportArchive" $false
    & $add 'Relatorios de erro do Windows'    "$env:ProgramData\Microsoft\Windows\WER\ReportQueue" $false
    & $add 'Logs antigos do sistema'          "$env:windir\Logs\CBS" $true '*.cab'

    # Cache do Windows Update: so quando nao ha instalacao em andamento
    $wuOcupado = $true
    try { $wuOcupado = (New-Object -ComObject Microsoft.Update.Installer).IsBusy } catch {}
    if (-not $wuOcupado) { & $add 'Cache do Windows Update' "$env:windir\SoftwareDistribution\Download" $false }

    $emUso = @(Get-Process -Name chrome, msedge, firefox -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessName } | Select-Object -Unique)
    foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
        $l = Join-Path $u.FullName 'AppData\Local'
        if (-not (Test-Path -LiteralPath $l)) { continue }
        & $add 'Temporarios de usuarios'        "$l\Temp" $true
        & $add 'Cache de internet do Windows'   "$l\Microsoft\Windows\INetCache" $true
        & $add 'Despejos de falha de programas' "$l\CrashDumps" $false
        & $add 'Cache de miniaturas'            "$l\Microsoft\Windows\Explorer" $false 'thumbcache_*.db' $false
        if ($emUso -notcontains 'chrome') {
            & $add 'Cache de navegadores' "$l\Google\Chrome\User Data\*\Cache" $false
            & $add 'Cache de navegadores' "$l\Google\Chrome\User Data\*\Code Cache" $false
        }
        if ($emUso -notcontains 'msedge') {
            & $add 'Cache de navegadores' "$l\Microsoft\Edge\User Data\*\Cache" $false
            & $add 'Cache de navegadores' "$l\Microsoft\Edge\User Data\*\Code Cache" $false
        }
        if ($emUso -notcontains 'firefox') {
            & $add 'Cache de navegadores' "$l\Mozilla\Firefox\Profiles\*\cache2" $false
        }
    }
    return $alvos.ToArray()
}

function Get-ArquivosAlvo($Alvo, [datetime]$Limite) {
    $p = @{ LiteralPath = $Alvo.Pasta; Filter = $Alvo.Filtro; File = $true; Force = $true; ErrorAction = 'SilentlyContinue' }
    if ($Alvo.Recursivo) { $p.Recurse = $true }
    $arqs = Get-ChildItem @p
    if ($Alvo.SoAntigos) { $arqs = $arqs | Where-Object { $_.LastWriteTime -lt $Limite } }
    return $arqs
}

function Measure-ArquivosDescartaveis {
    $limite = (Get-Date).AddDays(-$Config.DiasArquivosTemp)
    $total = 0
    foreach ($a in Get-AlvosLimpeza) {
        $s = (Get-ArquivosAlvo $a $limite | Measure-Object Length -Sum).Sum
        if ($s) { $total += $s }
    }
    return $total
}

# =====================================================================
#  DESEMPENHO - VERIFICACOES
# =====================================================================
function Test-Desempenho {
    Write-Etapa 'Desempenho'
    $os   = Get-CimInstance Win32_OperatingSystem
    $cs   = Get-CimInstance Win32_ComputerSystem
    $cpus = @(Get-CimInstance Win32_Processor)
    $ramGB    = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    $nucleos  = ($cpus | Measure-Object NumberOfCores -Sum).Sum
    $threads  = ($cpus | Measure-Object NumberOfLogicalProcessors -Sum).Sum
    $script:Notebook = Test-Notebook
    $tipoSistema = Get-TipoMidia $env:SystemDrive
    $script:Hardware = '{0} | {1} nucleos/{2} threads | {3} GB RAM | disco do sistema: {4} | {5}' -f `
        $cpus[0].Name.Trim(), $nucleos, $threads, $ramGB, $tipoSistema, $(if ($script:Notebook) { 'notebook' } else { 'desktop' })
    Add-Resultado 'Desempenho' 'Hardware' 'Info' $script:Hardware

    # ---- Hardware: os dois maiores gargalos em equipamentos lentos ----
    if ($tipoSistema -eq 'HDD') {
        Add-Resultado 'Desempenho' 'Disco do sistema' 'Critico' 'HD mecanico: e a principal causa de lentidao no Windows 10/11. Trocar por SSD e a melhoria de maior impacto (boot e programas ate 5x mais rapidos).'
    } elseif ($tipoSistema -eq 'SSD') {
        Add-Resultado 'Desempenho' 'Disco do sistema' 'OK' 'SSD'
    }
    if ($ramGB -lt 3.5) {
        Add-Resultado 'Desempenho' 'Memoria instalada' 'Critico' "$ramGB GB: insuficiente para Windows 10/11. Upgrade para 8 GB recomendado."
    } elseif ($ramGB -lt 7) {
        Add-Resultado 'Desempenho' 'Memoria instalada' 'Alerta' "$ramGB GB: limitado para navegador + Office + sistema. Upgrade para 8 GB (16 GB em uso intenso)."
    } else {
        Add-Resultado 'Desempenho' 'Memoria instalada' 'OK' "$ramGB GB"
    }

    # ---- Medicao em tempo real ----
    $seg = if ($Rapido) { 5 } elseif ($script:SegundosMedicaoForcado) { $script:SegundosMedicaoForcado } else { $Config.SegundosMedicao }
    Write-Host "  Medindo CPU, memoria e disco por $seg segundos (evite usar o computador)..." -ForegroundColor DarkGray
    $m = Get-MedicaoDesempenho -Segundos $seg
    $script:Medicao = $m
    Add-ResultadosRepouso $m
    if (-not $Rapido -and -not $script:SegundosMedicaoForcado) {
        $cmp = Get-ComparacaoRepouso $m
        if ($cmp) { Add-Resultado 'Desempenho' 'Antes x agora (repouso)' 'Info' $cmp }
    }

    if ($null -ne $m.CPU) {
        $topCpu = Format-TopProcessos $m.Processos 'CPU'
        if ($m.CPU -ge $Config.PercentualMaxCPU) {
            Add-Resultado 'Desempenho' 'Uso de CPU' 'Alerta' "Media $($m.CPU)% (pico $($m.CPUPico)%). Maiores consumidores: $topCpu"
        } else {
            Add-Resultado 'Desempenho' 'Uso de CPU' 'OK' "Media $($m.CPU)% (pico $($m.CPUPico)%). Maiores: $topCpu"
        }
    }

    $usoRam = [math]::Round((1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100, 0)
    $topRam = Format-TopProcessos $m.Processos 'RAMMB'
    if ($usoRam -ge $Config.PercentualMaxRAM) {
        Add-Resultado 'Desempenho' 'Uso de memoria' 'Alerta' "$usoRam% em uso: o Windows passa a usar o disco como memoria. Maiores consumidores: $topRam"
    } else {
        Add-Resultado 'Desempenho' 'Uso de memoria' 'OK' "$usoRam% em uso. Maiores: $topRam"
    }

    if ($null -ne $m.LatenciaMs) {
        $txt = "Tempo medio por operacao: $($m.LatenciaMs) ms, ocupacao $($m.DiscoOcup)%"
        if ($m.LatenciaMs -ge $Config.LatenciaMaxDiscoMs -or $m.DiscoOcup -ge 80) {
            Add-Resultado 'Desempenho' 'Resposta do disco' 'Alerta' "$txt. Disco saturado causa travamentos (ideal SSD < 5 ms)."
        } else {
            Add-Resultado 'Desempenho' 'Resposta do disco' 'OK' $txt
        }
    }

    # ---- Arquivo de paginacao ----
    if (-not $cs.AutomaticManagedPagefile -and -not (Get-CimInstance Win32_PageFileSetting -ErrorAction SilentlyContinue)) {
        Add-Resultado 'Desempenho' 'Arquivo de paginacao' 'Alerta' 'Desativado: com memoria cheia, programas travam ou fecham sozinhos.' 'Pagefile'
    }

    # ---- Tempo de inicializacao e o que o atrasa ----
    $logDiag = 'Microsoft-Windows-Diagnostics-Performance/Operational'
    try {
        $boots = @(Get-WinEvent -FilterHashtable @{ LogName = $logDiag; Id = 100 } -MaxEvents 5 -ErrorAction Stop)
        $tempos = foreach ($e in $boots) {
            $bt = ([xml]$e.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'BootTime' }
            if ($bt) { [double]$bt.'#text' / 1000 }
        }
        if ($tempos) {
            $media = [math]::Round(($tempos | Measure-Object -Average).Average, 0)
            if ($media -gt $Config.SegundosMaxBoot) {
                Add-Resultado 'Desempenho' 'Tempo de inicializacao' 'Alerta' "Media de $media s nas ultimas $(@($tempos).Count) inicializacoes (ideal < $($Config.SegundosMaxBoot) s)." 'Inicializacao'
            } else {
                Add-Resultado 'Desempenho' 'Tempo de inicializacao' 'OK' "Media de $media s"
            }
        }
    } catch {
        Add-Resultado 'Desempenho' 'Tempo de inicializacao' 'Info' 'Sem registros de diagnostico de inicializacao.'
    }

    $lentos = @(Get-EventosSeguro @{ LogName = $logDiag; Id = 101, 102, 103; StartTime = (Get-Date).AddDays(-30) })
    if ($lentos.Count -gt 0) {
        $agr = $lentos | ForEach-Object {
            $dados = @{}
            foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $dados[$n.Name] = $n.'#text' }
            $nome = if ($dados['FriendlyName']) { $dados['FriendlyName'] } else { $dados['Name'] }
            [pscustomobject]@{ Nome = $nome; Atraso = [double]$dados['DegradationTime'] }
        } | Where-Object { $_.Nome } | Group-Object Nome | ForEach-Object {
            [pscustomobject]@{ Nome = $_.Name; Vezes = $_.Count; Atraso = [math]::Round(((($_.Group | Measure-Object Atraso -Average).Average) / 1000), 1) }
        } | Sort-Object Atraso -Descending | Select-Object -First 5
        $maior = ($agr | Measure-Object Atraso -Maximum).Maximum
        $st = if ($maior -ge 5) { 'Alerta' } else { 'Info' }
        Add-Resultado 'Desempenho' 'O que atrasa a inicializacao (30 dias)' $st (($agr | ForEach-Object { "$($_.Nome) (+$($_.Atraso) s, $($_.Vezes)x)" }) -join '; ')
    }

    # ---- Programas de inicializacao ----
    $script:Inicializacao = @(Get-ItensInicializacao)
    $ativos = @($script:Inicializacao | Where-Object Ativo)
    $dispensaveis = @($ativos | Where-Object { $_.Dispensavel })
    $lista = ($ativos | ForEach-Object { if ($_.MemoriaMB) { "$($_.Nome) ($($_.MemoriaMB) MB)" } else { $_.Nome } }) -join ', '
    if ($ativos.Count -gt $Config.MaxItensInicializacao -or $dispensaveis.Count -gt 0) {
        $extra = if ($dispensaveis.Count) { " Dispensaveis: $(($dispensaveis.Nome) -join ', ')." } else { '' }
        Add-Resultado 'Desempenho' 'Programas na inicializacao' 'Alerta' "$($ativos.Count) ativo(s): $lista.$extra" 'Inicializacao'
    } else {
        Add-Resultado 'Desempenho' 'Programas na inicializacao' 'OK' "$($ativos.Count) ativo(s): $lista"
    }

    # ---- Plano de energia ----
    $esquema = (powercfg /getactivescheme) -join ' '
    $guid = if ($esquema -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $Matches[1].ToLower() } else { '' }
    $nomePlano = if ($esquema -match '\((.+)\)') { $Matches[1] } else { $guid }
    if ($guid -eq $GuidEconomia) {
        Add-Resultado 'Desempenho' 'Plano de energia' 'Alerta' "'$nomePlano': limita a velocidade do processador." 'PlanoEnergia'
    } else {
        Add-Resultado 'Desempenho' 'Plano de energia' 'OK' $nomePlano
    }

    # ---- Efeitos visuais (relevante em equipamentos modestos) ----
    $perfilFx = @(Get-PerfisCarregados) | Select-Object -First 1
    $fx = if ($perfilFx) { Get-RegValor "$($perfilFx.Raiz)\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" 'VisualFXSetting' } else { $null }
    $modesto = ($ramGB -lt 7) -or ($tipoSistema -eq 'HDD') -or ($nucleos -le 2)
    if ($fx -in 2, 3) {
        Add-Resultado 'Desempenho' 'Efeitos visuais' 'OK' 'Ajustados para desempenho/personalizados'
    } elseif ($modesto) {
        Add-Resultado 'Desempenho' 'Efeitos visuais' 'Alerta' 'Animacoes e transparencias ativas em equipamento modesto: consomem memoria e GPU.' 'EfeitosVisuais'
    } else {
        Add-Resultado 'Desempenho' 'Efeitos visuais' 'Info' 'Padrao do Windows (equipamento comporta).'
    }

    # ---- Saude dos discos fisicos ----
    try {
        foreach ($pd in Get-PhysicalDisk -ErrorAction Stop) {
            $rc = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            $partes = @("$($pd.MediaType) $($pd.BusType), $([math]::Round($pd.Size / 1GB, 0)) GB")
            $st = 'OK'
            if ($rc) {
                if ($rc.Wear -gt 0) {
                    $partes += "vida util consumida $($rc.Wear)%"
                    if ($rc.Wear -ge $Config.DesgasteMaxSSD) { $st = 'Alerta'; $partes += 'planeje a troca' }
                }
                if ($rc.Temperature -gt 0) {
                    $partes += "$($rc.Temperature) C"
                    if ($rc.Temperature -ge (Get-LimiteTemperatura "$($pd.MediaType)" "$($pd.BusType)")) { $st = 'Alerta'; $partes += 'temperatura alta (ventilacao)' }
                }
                if ($rc.ReadErrorsUncorrected -gt 0) { $st = 'Critico'; $partes += "$($rc.ReadErrorsUncorrected) erros de leitura nao corrigidos: faca backup" }
                if ($rc.PowerOnHours -gt 0) { $partes += "$($rc.PowerOnHours) h ligado" }
            }
            Add-Resultado 'Desempenho' "Disco $($pd.FriendlyName)" $st ($partes -join ', ')
        }
    } catch {}

    $errosDisco = @(Get-EventosSeguro @{ LogName = 'System'; Id = 7, 11, 51, 55, 129, 153; StartTime = (Get-Date).AddDays(-30) } |
                    Where-Object { $_.ProviderName -match '^(disk|Ntfs|stor|iaStor|nvme)' })
    if ($errosDisco.Count -gt 0) {
        Add-Resultado 'Desempenho' 'Erros de disco (30 dias)' 'Alerta' "$($errosDisco.Count) evento(s) de erro/timeout: disco, cabo ou controladora com problema causam travamentos. Faca backup e teste o disco."
    } else {
        Add-Resultado 'Desempenho' 'Erros de disco (30 dias)' 'OK' 'Nenhum'
    }

    $tarefa = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
    if ($tarefa -and "$($tarefa.State)" -eq 'Disabled') {
        Add-Resultado 'Desempenho' 'Otimizacao automatica de unidades' 'Alerta' 'Desativada: TRIM (SSD) e desfragmentacao (HD) nao estao rodando.' 'OtimizarDisco'
    } elseif ($tarefa) {
        Add-Resultado 'Desempenho' 'Otimizacao automatica de unidades' 'OK' 'Ativa'
    }

    # ---- Drivers / dispositivos com erro ----
    $dev = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' -ErrorAction SilentlyContinue |
             Where-Object { $_.ConfigManagerErrorCode -notin 22, 45 })
    if ($dev.Count -gt 0) {
        $nomes = ($dev | Select-Object -First 6 | ForEach-Object { "$(if ($_.Name) { $_.Name } else { $_.DeviceID }) (codigo $($_.ConfigManagerErrorCode))" }) -join '; '
        Add-Resultado 'Desempenho' 'Dispositivos com problema' 'Alerta' "$($dev.Count): $nomes. Instale o driver do fabricante."
    } else {
        Add-Resultado 'Desempenho' 'Dispositivos com problema' 'OK' 'Nenhum'
    }

    # ---- Carga do Defender nas varreduras agendadas ----
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) {
            $pref = Get-MpPreference -ErrorAction Stop
            if ($pref.ScanAvgCPULoadFactor -gt $Config.CargaCPUVarredura) {
                Add-Resultado 'Desempenho' 'CPU nas varreduras do Defender' 'Alerta' "Ate $($pref.ScanAvgCPULoadFactor)% da CPU durante varreduras agendadas (recomendado $($Config.CargaCPUVarredura)%). A protecao em tempo real nao e afetada." 'DefenderCPU'
            } else {
                Add-Resultado 'Desempenho' 'CPU nas varreduras do Defender' 'OK' "Limitada a $($pref.ScanAvgCPULoadFactor)%"
            }
        }
    } catch {}

    # ---- Processos em segundo plano controlados por politica (Edge, Widgets, Recall) ----
    $faltando = @(Get-PoliticasPendentes)
    if ($faltando.Count -gt 0) {
        Add-Resultado 'Desempenho' 'Processos em segundo plano' 'Alerta' ("$($faltando.Count) ajuste(s) pendente(s): " + (($faltando | ForEach-Object { $_.Desc }) -join '; ')) 'PoliticasMemoria'
    } else {
        Add-Resultado 'Desempenho' 'Processos em segundo plano' 'OK' 'Edge, Widgets e Recall sem processos desnecessarios'
    }
    Add-ResultadoServicosFundo

    # ---- Arquivos descartaveis ----
    Write-Host '  Calculando espaco ocupado por temporarios e caches...' -ForegroundColor DarkGray
    $desc = Measure-ArquivosDescartaveis
    $gb = [math]::Round($desc / 1GB, 2)
    if ($desc -gt ($Config.LimiteDescartaveisGB * 1GB)) {
        Add-Resultado 'Desempenho' 'Temporarios e caches' 'Alerta' "$gb GB que podem ser liberados (temporarios, caches, despejos de memoria, Windows Update)." 'LimpezaTemp'
    } else {
        Add-Resultado 'Desempenho' 'Temporarios e caches' 'OK' "$gb GB"
    }
}

# =====================================================================
#  DESEMPENHO - OTIMIZACOES (todas reversiveis, exceto limpeza)
# =====================================================================
function Set-PlanoEnergia {
    $atual = $null
    if (((powercfg /getactivescheme) -join ' ') -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $atual = $Matches[1] }
    if ($null -eq $script:Notebook) { $script:Notebook = Test-Notebook }
    $alvo = if ($script:Notebook) { $GuidEquilibrado } else { $GuidAltoDesempenho }
    if (((powercfg /list) -join ' ') -notmatch $alvo) { $alvo = $GuidEquilibrado }
    powercfg /setactive $alvo
    if ($LASTEXITCODE -ne 0) { throw "powercfg retornou codigo $LASTEXITCODE" }
    if ($atual) { $script:Desfazer.Add([pscustomobject]@{ Tipo = 'PlanoEnergia'; Nome = 'Plano'; Valor = $atual }) }
    $nome = if ($alvo -eq $GuidAltoDesempenho) { 'Alto desempenho' } else { 'Equilibrado' }
    Add-Acao 'Plano de energia' "Ativado: $nome"
}

function Set-EfeitosVisuaisDesempenho {
    # Desliga animacoes, sombras e transparencia; mantem fontes suavizadas e miniaturas.
    # Aplica em cada usuario com sessao aberta (funciona tambem como SYSTEM).
    $perfis = @(Get-PerfisCarregados)
    if ($perfis.Count -eq 0) { Add-Acao 'Efeitos visuais' 'Nenhum usuario com sessao aberta: nada alterado'; return }
    foreach ($u in $perfis) {
        $r = $u.Raiz
        Set-RegValorComBackup "$r\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects" 'VisualFXSetting' 3
        Set-RegValorComBackup "$r\Control Panel\Desktop" 'UserPreferencesMask' ([byte[]](0x90, 0x12, 0x03, 0x80, 0x10, 0x00, 0x00, 0x00)) 'Binary'
        Set-RegValorComBackup "$r\Control Panel\Desktop" 'FontSmoothing' '2' 'String'
        Set-RegValorComBackup "$r\Control Panel\Desktop\WindowMetrics" 'MinAnimate' '0' 'String'
        Set-RegValorComBackup "$r\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'TaskbarAnimations' 0
        Set-RegValorComBackup "$r\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" 'EnableTransparency' 0
        Set-RegValorComBackup "$r\Software\Microsoft\Windows\DWM" 'EnableAeroPeek' 0
        Add-Acao 'Efeitos visuais' "Ajustados para desempenho (usuario $($u.Nome); vale no proximo logon)"
    }
}

function Get-ServicosFundoAlvo([string]$TipoDisco) {
    return @($ServicosFundo | Where-Object { -not $_.SoHDD -or $TipoDisco -eq 'HDD' } | ForEach-Object { $_.Nome })
}

function Get-ServicosFundoPendentes {
    $pend = New-Object System.Collections.Generic.List[string]
    foreach ($n in (Get-ServicosFundoAlvo (Get-TipoMidia $env:SystemDrive))) {
        $sv = Get-CimInstance -ClassName Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
        if ($sv -and $sv.StartMode -in 'Auto', 'Manual') { $pend.Add("servico $n ativo") }
    }
    foreach ($t in $TarefasFundo) {
        $tk = Get-ScheduledTask -TaskPath $t.Caminho -TaskName $t.Nome -ErrorAction SilentlyContinue
        if ($tk -and "$($tk.State)" -ne 'Disabled') { $pend.Add("tarefa $($t.Nome) ativa") }
    }
    return $pend.ToArray()
}

function Add-ResultadoServicosFundo {
    $pend = @(Get-ServicosFundoPendentes)
    if ($pend.Count) {
        Add-Resultado 'Desempenho' 'Telemetria e servicos de fundo' 'Alerta' ("$($pend.Count) ajuste(s) pendente(s): " + ($pend -join '; ')) 'ServicosFundo'
    } else {
        Add-Resultado 'Desempenho' 'Telemetria e servicos de fundo' 'OK' 'Telemetria e servicos de fundo ajustados'
    }
}

# Unico lugar do script que desativa servico: so os da lista $ServicosFundo, com registro para o Desfazer
function Set-ServicosFundo {
    foreach ($n in (Get-ServicosFundoAlvo (Get-TipoMidia $env:SystemDrive))) {
        $sv = Get-CimInstance -ClassName Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
        if (-not $sv -or $sv.StartMode -notin 'Auto', 'Manual') { continue }
        $modo = if ($sv.StartMode -eq 'Manual') { 'demand' }
                elseif ((Get-RegValor "HKLM:\SYSTEM\CurrentControlSet\Services\$n" 'DelayedAutostart') -eq 1) { 'delayed-auto' }
                else { 'auto' }
        $saida = & sc.exe config $n start= disabled 2>&1
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config $n falhou: $saida" }
        $script:Desfazer.Add([pscustomobject]@{ Tipo = 'Servico'; Nome = $n; Valor = $modo; Rodando = ($sv.State -eq 'Running') })
        if ($sv.State -eq 'Running') { Stop-Service -Name $n -Force -ErrorAction SilentlyContinue }
        Add-Acao "Servico $n" 'Desativado'
    }
    foreach ($t in $TarefasFundo) {
        $tk = Get-ScheduledTask -TaskPath $t.Caminho -TaskName $t.Nome -ErrorAction SilentlyContinue
        if (-not $tk -or "$($tk.State)" -eq 'Disabled') { continue }
        Disable-ScheduledTask -TaskPath $t.Caminho -TaskName $t.Nome -ErrorAction Stop | Out-Null
        $script:Desfazer.Add([pscustomobject]@{ Tipo = 'TarefaAtiva'; Caminho = $t.Caminho; Nome = $t.Nome })
        Add-Acao "Tarefa $($t.Nome)" 'Desativada'
    }
}

function Get-PoliticasPendentes {
    return @($PoliticasMemoria | Where-Object { -not $_.Opcional -and (Get-RegValor $_.Caminho $_.Nome) -ne $_.Valor })
}

# Cada politica e aplicada separada: uma negada nao impede as outras. Opcional negada (ex.: UCPD)
# vira aviso; obrigatoria negada e informada no fim, depois de aplicar todas as demais.
function Set-PoliticasMemoria {
    $falhas = New-Object System.Collections.Generic.List[string]
    foreach ($p in $PoliticasMemoria) {
        if ((Get-RegValor $p.Caminho $p.Nome) -eq $p.Valor) { continue }
        try {
            Set-RegValorComBackup $p.Caminho $p.Nome $p.Valor
            Add-Acao 'Politica de memoria' $p.Desc
        } catch {
            if ($p.Opcional) {
                Write-Host "  [AVISO] $($p.Desc): o Windows protege este valor e nao permite alterar por script (nada a fazer)." -ForegroundColor Yellow
            } else {
                $falhas.Add("$($p.Desc) ($($_.Exception.Message))")
            }
        }
    }
    if ($falhas.Count) { throw ("nao aplicado: " + ($falhas -join '; ')) }
}

function Invoke-OtimizarInicializacao {
    $itens = @(Get-ItensInicializacao | Where-Object { $_.Ativo -and -not $_.Essencial })
    if ($itens.Count -eq 0) { Write-Host '  Nenhum programa dispensavel na inicializacao.' -ForegroundColor Green; return }
    $desativados = 0
    foreach ($i in $itens) {
        if ($Forcar) {
            if (-not $i.Dispensavel) { continue }   # sem supervisao, so os conhecidos
        } else {
            $mem = if ($i.MemoriaMB) { ", usando $($i.MemoriaMB) MB agora" } else { '' }
            $sug = if ($i.Dispensavel) { ' [recomendado]' } else { '' }
            if (-not (Confirmar "  Desativar '$($i.Nome)' na inicializacao$sug ($($i.Escopo)$mem)?")) { continue }
        }
        # Mesmo mecanismo do Gerenciador de Tarefas: reversivel, nao apaga nada
        Set-RegValorComBackup $i.Aprovacao $i.Nome ([byte[]](3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) 'Binary'
        Write-Host "  [DESATIVADO] $($i.Nome)" -ForegroundColor Green
        Add-Acao "Inicializacao: $($i.Nome)" 'Desativado (reversivel)'
        $desativados++
    }
    Write-Host "  $desativados programa(s) desativado(s) na inicializacao. Continuam instalados e abrem normalmente quando usados." -ForegroundColor Green
}

function Optimize-Discos {
    Write-Etapa 'Otimizacao de unidades'
    $tarefa = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
    if ($tarefa -and "$($tarefa.State)" -eq 'Disabled') {
        Enable-ScheduledTask -InputObject $tarefa -ErrorAction Stop | Out-Null
        $script:Desfazer.Add([pscustomobject]@{ Tipo = 'Tarefa'; Caminho = '\Microsoft\Windows\Defrag\'; Nome = 'ScheduledDefrag'; Valor = 'Disabled' })
        Add-Acao 'Otimizacao automatica de unidades' 'Reativada'
    }
    $volumes = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and "$($_.DriveType)" -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' })
    foreach ($v in $volumes) {
        $l = [string]$v.DriveLetter
        $tipo = Get-TipoMidia $l
        try {
            switch ($tipo) {
                'SSD' { Write-Host "  ${l}: SSD - executando TRIM..."; Optimize-Volume -DriveLetter $l -ReTrim -ErrorAction Stop; $r = 'TRIM executado' }
                'HDD' { Write-Host "  ${l}: HD - desfragmentando (pode demorar)..."; Optimize-Volume -DriveLetter $l -Defrag -ErrorAction Stop; $r = 'Desfragmentado' }
                default { Write-Host "  ${l}: otimizacao padrao do Windows..."; Optimize-Volume -DriveLetter $l -ErrorAction Stop; $r = 'Otimizado' }
            }
            Add-Acao "Unidade ${l}:" $r
        } catch {
            Write-Host "  [FALHA] ${l}: $($_.Exception.Message)" -ForegroundColor Red
            Add-Acao "Unidade ${l}:" "Falha: $($_.Exception.Message)"
        }
    }
}

function Set-DefenderCargaCPU {
    $pref = Get-MpPreference
    $script:Desfazer.Add([pscustomobject]@{ Tipo = 'Defender'; Nome = 'ScanAvgCPULoadFactor'; Valor = $pref.ScanAvgCPULoadFactor })
    Set-MpPreference -ScanAvgCPULoadFactor $Config.CargaCPUVarredura
    Set-MpPreference -ScanOnlyIfIdleEnabled $true -ErrorAction SilentlyContinue
    try { Set-MpPreference -EnableLowCpuPriority $true -ErrorAction Stop } catch {}
    Add-Acao 'Defender' "Varreduras agendadas limitadas a $($Config.CargaCPUVarredura)% da CPU"
}

function Set-PagefileAutomatico {
    $cs = Get-CimInstance Win32_ComputerSystem
    Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $true }
    $script:Desfazer.Add([pscustomobject]@{ Tipo = 'Pagefile'; Nome = 'AutomaticManagedPagefile'; Valor = $false })
    Add-Acao 'Arquivo de paginacao' 'Gerenciado automaticamente pelo Windows (vale apos reiniciar)'
}

function Get-BloatwareInstalado {
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
        $pkg = $_
        $alvo = $BloatwareAppx | Where-Object { $pkg.Name -like $_ }
        $prot = $AppxProtegidos | Where-Object { $pkg.Name -like $_ }
        $alvo -and -not $prot -and -not $pkg.NonRemovable
    } | Sort-Object Name -Unique
}

function Get-Win32Suspeitos {
    $chaves = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($u in Get-PerfisCarregados) { $chaves += "$($u.Raiz)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    Get-ItemProperty $chaves -ErrorAction SilentlyContinue | Where-Object {
        $p = $_
        $p.DisplayName -and ($Win32Suspeitos | Where-Object { $p.DisplayName -like $_ })
    } | Sort-Object DisplayName -Unique
}

function Test-Software {
    Write-Etapa 'Aplicativos indesejados'
    $bloat = @(Get-BloatwareInstalado)
    if ($bloat.Count -gt 0) {
        Add-Resultado 'Software' 'Bloatware (Store)' 'Alerta' "$($bloat.Count): $(($bloat.Name) -join ', '). Para remover: -Modo Corrigir -RemoverBloatware -Forcar (ou opcao 4 do menu). A remocao fica sem Desfazer: para voltar, reinstalar pela Microsoft Store."
    } else { Add-Resultado 'Software' 'Bloatware (Store)' 'OK' 'Nenhum encontrado' }

    $w32 = @(Get-Win32Suspeitos)
    if ($w32.Count -gt 0) {
        Add-Resultado 'Software' 'Programas suspeitos/indesejados' 'Alerta' ("Revisar e desinstalar manualmente: " + (($w32.DisplayName) -join ', '))
    } else { Add-Resultado 'Software' 'Programas suspeitos/indesejados' 'OK' 'Nenhum encontrado' }
}

$script:AuditoriaParcial = $false
function Invoke-Auditoria([switch]$SoDesempenho) {
    $script:Resultados.Clear()
    $script:AuditoriaParcial = [bool]$SoDesempenho
    Test-SistemaOperacional
    if (-not $SoDesempenho) {
        Test-Antivirus
        Test-Firewall
        Test-Atualizacoes
        Test-ConfiguracoesSeguranca
    }
    Test-SaudeSistema
    if (-not $SoDesempenho) { Test-Software }
    Test-Desempenho
    $c = @($script:Resultados | Where-Object Status -eq 'Critico').Count
    $a = @($script:Resultados | Where-Object Status -eq 'Alerta').Count
    $notas = if ($SoDesempenho) { "Desempenho: $(Get-Nota -Desempenho)/100" } else { "Seguranca: $(Get-Nota)/100 | Desempenho: $(Get-Nota -Desempenho)/100" }
    Write-Host ("`nResumo: {0} critico(s), {1} alerta(s). {2}" -f $c, $a, $notas) -ForegroundColor White
}

function Get-Nota([switch]$Desempenho) {
    $r = @($script:Resultados | Where-Object { ($_.Categoria -eq 'Desempenho') -eq [bool]$Desempenho })
    $c = @($r | Where-Object Status -eq 'Critico').Count
    $a = @($r | Where-Object Status -eq 'Alerta').Count
    if ($Desempenho) { return [math]::Max(0, 100 - ($c * 15) - ($a * 6)) }
    return [math]::Max(0, 100 - ($c * 10) - ($a * 4))
}

function Invoke-OtimizacaoDesempenho {
    Invoke-Auditoria -SoDesempenho
    $antes = Get-Nota -Desempenho
    New-PontoRestauracao
    Invoke-Correcoes -Escopo Desempenho
    Write-Host "`nReavaliando desempenho..." -ForegroundColor Cyan
    $script:SegundosMedicaoForcado = 10
    try { Invoke-Auditoria -SoDesempenho } finally { $script:SegundosMedicaoForcado = $null }
    Write-Host ("Nota de desempenho: {0} -> {1}/100. Reinicie o computador para aplicar inicializacao, efeitos visuais e paginacao." -f $antes, (Get-Nota -Desempenho)) -ForegroundColor Green
    return (Export-Relatorio)
}

# =====================================================================
#  CORRECOES
# =====================================================================
# Um clique no Tactical: mede em repouso, aplica todos os ajustes de desempenho (com Desfazer),
# remove os apps indesejados da Store (SEM Desfazer: excecao aprovada pela Lions) e limpa temporarios.
function Invoke-Otimizar {
    Write-Host 'Otimizacao completa: mede o consumo em repouso, aplica os ajustes (com Desfazer), remove apps indesejados da Store e limpa temporarios.' -ForegroundColor Cyan
    Invoke-Auditoria -SoDesempenho
    $antes = Get-Nota -Desempenho
    if (-not (Confirmar 'Aplicar a otimizacao completa? (ajustes com Desfazer; apps removidos so voltam reinstalando pela Store)')) {
        Add-Acao 'Otimizar' 'Nao confirmado (sem -Forcar): nada foi alterado'
        return (Export-Relatorio)
    }
    if ($script:Medicao -and -not (Test-Path -LiteralPath (Join-Path $PastaSaida 'medicao-repouso.json'))) { Save-MedicaoRepouso $script:Medicao }
    New-PontoRestauracao
    Invoke-Correcoes -Escopo Desempenho
    Remove-Bloatware
    if (-not $script:LimpezaFeita) {
        try { Clear-ArquivosTemporarios }
        catch { Write-Host "  [FALHA] Limpeza de temporarios: $($_.Exception.Message). Os ajustes ja aplicados continuam valendo." -ForegroundColor Red }
    }
    Write-Host "`nReavaliando..." -ForegroundColor Cyan
    $script:SegundosMedicaoForcado = 10
    try { Invoke-Auditoria -SoDesempenho } finally { $script:SegundosMedicaoForcado = $null }
    Write-Host ("Nota de desempenho: {0} -> {1}/100." -f $antes, (Get-Nota -Desempenho)) -ForegroundColor Green
    Write-Host 'Reinicie o computador. Depois de um dia de uso, rode o Diagnostico para ver o consumo em repouso antes x agora.' -ForegroundColor Green
    Write-Host 'Para voltar os ajustes: Desfazer (os apps removidos so voltam pela Microsoft Store).' -ForegroundColor Green
    return (Export-Relatorio)
}

function New-PontoRestauracao {
    if ($SemPontoRestauracao) { return }
    Write-Etapa 'Ponto de restauracao'
    try {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
        $chave = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
        $orig = Get-RegValor $chave 'SystemRestorePointCreationFrequency'
        Set-RegValor $chave 'SystemRestorePointCreationFrequency' 0
        Checkpoint-Computer -Description "WinSecCheck $Carimbo" -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        if ($null -eq $orig) { Remove-ItemProperty $chave 'SystemRestorePointCreationFrequency' -ErrorAction SilentlyContinue }
        else { Set-RegValor $chave 'SystemRestorePointCreationFrequency' $orig }
        Write-Host '  Ponto de restauracao criado.' -ForegroundColor Green
        Add-Acao 'Ponto de restauracao' 'Criado'
    } catch {
        Write-Warning "Nao foi possivel criar ponto de restauracao: $($_.Exception.Message)"
        Add-Acao 'Ponto de restauracao' "Falha: $($_.Exception.Message)"
        # Sem supervisao (-Forcar ou SYSTEM) nunca segue sem ponto de restauracao
        if ($Forcar -or $script:ComoSystem) {
            throw 'Ponto de restauracao nao criado: execucao cancelada antes de qualquer alteracao. Ative a Protecao do Sistema ou use -SemPontoRestauracao.'
        }
        if (-not (Confirmar 'Continuar mesmo assim?')) { throw 'Cancelado pelo usuario.' }
    }
}

function Install-AtualizacoesWindows {
    Write-Etapa 'Instalando atualizacoes do Windows'
    $sessao = New-Object -ComObject Microsoft.Update.Session
    $res = $sessao.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if ($res.Updates.Count -eq 0) { Write-Host '  Nenhuma atualizacao pendente.'; return }
    $col = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $res.Updates) {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$col.Add($u); Write-Host "  - $($u.Title)"
    }
    Write-Host '  Baixando...'
    $dl = $sessao.CreateUpdateDownloader(); $dl.Updates = $col; [void]$dl.Download()
    Write-Host '  Instalando...'
    $inst = $sessao.CreateUpdateInstaller(); $inst.Updates = $col
    $r = $inst.Install()
    $txt = @{ 2 = 'Sucesso'; 3 = 'Sucesso com erros'; 4 = 'Falhou'; 5 = 'Abortado' }[[int]$r.ResultCode]
    Write-Host "  Resultado: $txt. Reinicio necessario: $($r.RebootRequired)" -ForegroundColor Green
    Add-Acao 'Windows Update' "$txt ($($col.Count) atualizacoes). Reinicio: $($r.RebootRequired)"
}

$script:LimpezaFeita = $false
# FreeSpace vem como UInt64: a conta e feita em double (o Max com 0 inteiro estourava acima de 2 GB)
function Get-GanhoMB([double]$Antes, [double]$Depois) {
    return [math]::Round([math]::Max([double]0, $Depois - $Antes) / 1MB, 0)
}

function Clear-ArquivosTemporarios {
    Write-Etapa 'Limpeza avancada (temporarios, caches, despejos de memoria, Windows Update)'
    $ErrorActionPreference = 'Continue'
    $livreAntes = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace
    $limite = (Get-Date).AddDays(-$Config.DiasArquivosTemp)
    $alvos = @(Get-AlvosLimpeza)
    $porCategoria = [ordered]@{}

    $pararWU = [bool]($alvos | Where-Object { $_.Nome -eq 'Cache do Windows Update' })
    if ($pararWU) { Stop-Service -Name wuauserv, bits -Force -ErrorAction SilentlyContinue }
    try {
        foreach ($a in $alvos) {
            $bytes = 0
            foreach ($f in @(Get-ArquivosAlvo $a $limite)) {
                try { $t = $f.Length; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $bytes += $t } catch {}
            }
            if (-not $porCategoria.Contains($a.Nome)) { $porCategoria[$a.Nome] = 0 }
            $porCategoria[$a.Nome] += $bytes
        }
    } finally {
        if ($pararWU) { Start-Service -Name bits, wuauserv -ErrorAction SilentlyContinue }
    }

    # Cache de otimizacao de entrega (atualizacoes compartilhadas entre PCs)
    try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop; $porCategoria['Cache de Delivery Optimization'] = -1 } catch {}

    # Lixeira: contem arquivos do usuario, por isso so com confirmacao explicita (nunca com -Forcar)
    if (-not $Forcar) {
        $lixeiras = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { Join-Path "$($_.DeviceID)\" '$Recycle.Bin' } | Where-Object { Test-Path -LiteralPath $_ })
        $tamLix = 0
        foreach ($lx in $lixeiras) { $s = (Get-ChildItem -LiteralPath $lx -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum; if ($s) { $tamLix += $s } }
        if ($tamLix -gt 50MB -and (Confirmar "  Esvaziar a Lixeira de TODOS os usuarios ($([math]::Round($tamLix / 1MB, 0)) MB)?")) {
            foreach ($lx in $lixeiras) {
                Get-ChildItem -LiteralPath $lx -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            $porCategoria['Lixeira'] = $tamLix
        }
    }

    # Componentes antigos do Windows Update (WinSxS): seguro, porem demorado
    if (-not $Rapido -and (Confirmar '  Remover versoes antigas de componentes do Windows (DISM, 5-15 min)?')) {
        Write-Host '  Executando DISM /StartComponentCleanup...' -ForegroundColor DarkGray
        DISM.exe /Online /Cleanup-Image /StartComponentCleanup | Out-Null
        Add-Acao 'DISM StartComponentCleanup' "Codigo de saida $LASTEXITCODE"
    }

    foreach ($k in $porCategoria.Keys) {
        $v = $porCategoria[$k]
        $txt = if ($v -lt 0) { 'limpo' } else { "$([math]::Round($v / 1MB, 1)) MB" }
        Write-Host ("  {0,-34} {1}" -f $k, $txt)
        if ($v -ne 0) { Add-Acao "Limpeza: $k" $txt }
    }
    $livreDepois = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace
    $ganho = Get-GanhoMB $livreAntes $livreDepois
    Write-Host "  Espaco livre ganho em ${env:SystemDrive}: $ganho MB" -ForegroundColor Green
    Add-Acao 'Limpeza avancada' "$ganho MB liberados em $env:SystemDrive"
    $script:LimpezaFeita = $true
}

# =====================================================================
#  FIREWALL NAS ESTACOES: levantamento (somente leitura) e proposta
#  Liga o firewall sem parar sistemas: descobre o que cada maquina recebe da rede,
#  propoe liberacoes so para isso e so para a rede da empresa.
# =====================================================================
$ProcessosSistemaFw = @('svchost', 'lsass', 'wininit', 'services', 'spoolsv', 'System', 'Idle')
$PortasBancoFw = @(1433, 1521, 3050, 3306, 5432, 27017)
$DescricaoPortaFw = @{ 445 = 'Compartilhamento de arquivos'; 1433 = 'SQL Server'; 1521 = 'Oracle'; 3050 = 'Firebird'; 3306 = 'MySQL'; 5432 = 'PostgreSQL'; 27017 = 'MongoDB'; 3389 = 'Area de Trabalho Remota' }
$UdpIgnorarFw = @('chrome', 'msedge', 'firefox', 'msedgewebview2', 'Teams', 'ms-teams', 'OneDrive', 'AnyDesk', 'MeshAgent', 'tacticalrmm', 'wazuh-agent', 'Spotify')
$ArquivoLevantamentoFw = 'levantamento-firewall.json'

function ConvertTo-NumeroIp([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    if ($b.Count -ne 4) { throw "Nao e IPv4: $Ip" }
    return ([int64]$b[0] * 16777216) + ([int64]$b[1] * 65536) + ([int64]$b[2] * 256) + [int64]$b[3]
}

function Test-IpNaRede([string]$Ip, [string]$Cidr) {
    try {
        $partes = $Cidr -split '/'
        $tamanho = [math]::Pow(2, 32 - [int]$partes[1])
        return ([math]::Floor((ConvertTo-NumeroIp $Ip) / $tamanho) -eq [math]::Floor((ConvertTo-NumeroIp $partes[0]) / $tamanho))
    } catch { return $false }
}

function Test-IpPrivado([string]$Ip) {
    foreach ($c in '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16') { if (Test-IpNaRede $Ip $c) { return $true } }
    return $false
}

# Redes IPv4 privadas das placas desta maquina (ex.: 192.168.2.0/24). APIPA, loopback e IP publico ficam de fora.
function Get-RedesEmpresa {
    $redes = foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
        $ip = "$($a.IPAddress)"
        $prefixo = [int]$a.PrefixLength
        if ($prefixo -lt 8 -or $prefixo -ge 32) { continue }
        if (-not (Test-IpPrivado $ip)) { continue }
        $tamanho = [math]::Pow(2, 32 - $prefixo)
        $base = [int64]([math]::Floor((ConvertTo-NumeroIp $ip) / $tamanho) * $tamanho)
        '{0}.{1}.{2}.{3}/{4}' -f [int64][math]::Floor($base / 16777216), ([int64][math]::Floor($base / 65536) % 256), ([int64][math]::Floor($base / 256) % 256), ($base % 256), $prefixo
    }
    return @($redes | Select-Object -Unique)
}

function ConvertTo-IpSimples([string]$Ip) { return ($Ip -replace '^::ffff:', '') }

# Uma rodada de leitura: o que escuta, quem conectou, UDP de terceiros, compartilhamentos e impressora.
function Get-AmostraFirewall([int]$Amostras = 6, [int]$IntervaloSegundos = 10) {
    $svcPorProc = @{}
    foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
        if ($s.ProcessId) { $k = "$($s.ProcessId)"; $svcPorProc[$k] = @($svcPorProc[$k]) + $s.Name | Where-Object { $_ } }
    }
    $procs = @{}
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) { $procs["$($p.Id)"] = $p }

    $escuta = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' } | Group-Object LocalPort | ForEach-Object {
            $c = $_.Group[0]; $porta = [int]$_.Name; $idProc = "$($c.OwningProcess)"
            $p = $procs[$idProc]
            $nome = if ($p) { $p.ProcessName } else { '?' }
            $caminho = if ($idProc -eq '4') { 'System' } elseif ($p) { $p.Path } else { $null }
            [pscustomobject]@{
                Porta = $porta; Processo = $nome; Caminho = $caminho
                Servicos = (@($svcPorProc[$idProc]) | Select-Object -First 4) -join ', '
                Sistema = [bool](($nome -in $ProcessosSistemaFw) -and ($porta -ge 49152 -or $porta -in 135, 5040, 5357, 7680))
            }
        })
    $portas = @($escuta | ForEach-Object { $_.Porta })

    $entradas = @{}
    for ($i = 1; $i -le $Amostras; $i++) {
        foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $portas -contains [int]$_.LocalPort })) {
            $origem = ConvertTo-IpSimples "$($c.RemoteAddress)"
            if ($origem -in '127.0.0.1', '::1' -or $origem -eq (ConvertTo-IpSimples "$($c.LocalAddress)")) { continue }
            $entradas["$($c.LocalPort)|$origem"] = [pscustomobject]@{ Porta = [int]$c.LocalPort; Origem = $origem }
        }
        if ($i -lt $Amostras) { Start-Sleep -Seconds $IntervaloSegundos }
    }

    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' -and $_.LocalPort -lt 49152 } | ForEach-Object {
            $p = $procs["$($_.OwningProcess)"]
            $nome = if ($p) { $p.ProcessName } else { '?' }
            if ($nome -notin $ProcessosSistemaFw -and $nome -notin $UdpIgnorarFw -and $nome -ne '?') { [pscustomobject]@{ Porta = [int]$_.LocalPort; Processo = $nome } }
        } | Sort-Object Porta -Unique)

    [pscustomobject]@{
        Data = (Get-Date -Format 'yyyy-MM-dd')
        Redes = @(Get-RedesEmpresa)
        Escuta = $escuta
        Entradas = @($entradas.Values)
        UdpTerceiros = $udp
        Compartilhamentos = @(Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        ImpressoraCompartilhada = [bool](@(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Shared }).Count -gt 0)
    }
}

function New-LevantamentoVazio {
    [pscustomobject]@{ Dias = @(); Redes = @(); Portas = @(); UdpTerceiros = @(); Compartilhamentos = @(); ImpressoraCompartilhada = $false }
}

function Read-LevantamentoFirewall([string]$Caminho) {
    if (-not (Test-Path -LiteralPath $Caminho)) { return (New-LevantamentoVazio) }
    try {
        $l = Get-Content -Raw -LiteralPath $Caminho | ConvertFrom-Json -ErrorAction Stop
        if (-not $l -or -not ($l.PSObject.Properties.Name -contains 'Dias')) { throw 'formato invalido' }
    } catch {
        Write-Warning "Levantamento de firewall ilegivel ($($_.Exception.Message)). Guardado como .corrompido; o levantamento recomeca."
        Move-Item -LiteralPath $Caminho -Destination "$Caminho.corrompido" -Force
        return (New-LevantamentoVazio)
    }
    [pscustomobject]@{
        Dias = @($l.Dias | Where-Object { $_ }); Redes = @($l.Redes | Where-Object { $_ })
        Portas = @($l.Portas | Where-Object { $_ }); UdpTerceiros = @($l.UdpTerceiros | Where-Object { $_ })
        Compartilhamentos = @($l.Compartilhamentos | Where-Object { $_ }); ImpressoraCompartilhada = [bool]$l.ImpressoraCompartilhada
    }
}

function Merge-LevantamentoFirewall($Levantamento, $Amostra) {
    $mapa = [ordered]@{}
    foreach ($p in @($Levantamento.Portas)) {
        $mapa["$($p.Porta)"] = [pscustomobject]@{
            Porta = [int]$p.Porta; Processo = $p.Processo; Caminho = $p.Caminho; Servicos = $p.Servicos; Sistema = [bool]$p.Sistema
            Origens = @($p.Origens | Where-Object { $_ }); AmostrasComUso = [int]$p.AmostrasComUso; Primeira = $p.Primeira; Ultima = $p.Ultima
        }
    }
    foreach ($e in @($Amostra.Escuta)) {
        $k = "$($e.Porta)"
        if (-not $mapa.Contains($k)) {
            $mapa[$k] = [pscustomobject]@{ Porta = [int]$e.Porta; Processo = $e.Processo; Caminho = $e.Caminho; Servicos = $e.Servicos; Sistema = [bool]$e.Sistema; Origens = @(); AmostrasComUso = 0; Primeira = $Amostra.Data; Ultima = $Amostra.Data }
        } else {
            $o = $mapa[$k]; $o.Ultima = $Amostra.Data
            if ($e.Caminho) { $o.Processo = $e.Processo; $o.Caminho = $e.Caminho; $o.Sistema = [bool]$e.Sistema }
        }
    }
    foreach ($g in @($Amostra.Entradas) | Group-Object Porta) {
        if ($mapa.Contains("$($g.Name)")) {
            $o = $mapa["$($g.Name)"]
            $o.Origens = @(@($o.Origens) + @($g.Group | ForEach-Object { $_.Origem }) | Where-Object { $_ } | Select-Object -Unique)
            $o.AmostrasComUso = [int]$o.AmostrasComUso + 1
        }
    }
    $udp = [ordered]@{}
    foreach ($u in @($Levantamento.UdpTerceiros) + @($Amostra.UdpTerceiros)) { if ($u) { $udp["$($u.Porta)"] = $u } }
    [pscustomobject]@{
        Dias = @(@($Levantamento.Dias) + $Amostra.Data | Where-Object { $_ } | Select-Object -Unique)
        Redes = @(@($Levantamento.Redes) + @($Amostra.Redes) | Where-Object { $_ } | Select-Object -Unique)
        Portas = @($mapa.Values)
        UdpTerceiros = @($udp.Values)
        Compartilhamentos = @(@($Levantamento.Compartilhamentos) + @($Amostra.Compartilhamentos) | Where-Object { $_ } | Select-Object -Unique)
        ImpressoraCompartilhada = [bool]($Levantamento.ImpressoraCompartilhada -or $Amostra.ImpressoraCompartilhada)
    }
}

function Save-LevantamentoFirewall($Levantamento, [string]$Caminho) {
    ConvertTo-Json -InputObject $Levantamento -Depth 6 | Set-Content -LiteralPath $Caminho -Encoding UTF8
    Set-DonoAdministradores $Caminho
}

# Decide o que liberar. Funcao pura: so le o levantamento.
function Get-PropostaFirewall($Levantamento) {
    $regras = New-Object System.Collections.Generic.List[object]
    $nao = New-Object System.Collections.Generic.List[object]
    $alertas = New-Object System.Collections.Generic.List[string]
    $redes = @($Levantamento.Redes | Where-Object { $_ })
    if ($redes.Count -eq 0) { $alertas.Add('Nenhuma rede da empresa registrada: nada sera liberado.') }
    $pastas = @($Levantamento.Compartilhamentos | Where-Object { $_ -and $_ -notmatch '\$$' })

    foreach ($p in @($Levantamento.Portas) | Sort-Object { [int]$_.Porta }) {
        if ($p.Sistema) { continue }
        $porta = [int]$p.Porta
        $origens = @($p.Origens | Where-Object { $_ })
        foreach ($x in @($origens | Where-Object { -not (Test-IpPrivado $_) })) {
            $alertas.Add("Porta $porta ($($p.Processo)): conexao de origem publica $x NAO sera liberada.")
        }
        $privadas = @($origens | Where-Object { Test-IpPrivado $_ })
        $fora = @($privadas | Where-Object { $ip = $_; -not @($redes | Where-Object { Test-IpNaRede $ip $_ }).Count })
        $motivo = if ($privadas.Count -gt 0) { 'conexoes observadas de ' + ($privadas -join ', ') }
                  elseif ($porta -in $PortasBancoFw) { 'banco de dados' }
                  elseif ($porta -eq 445 -and $pastas.Count -gt 0) { 'pasta compartilhada: ' + ($pastas -join ', ') }
                  else { $null }
        if (-not $motivo) {
            $nao.Add([pscustomobject]@{ Porta = $porta; Processo = $p.Processo; Motivo = 'em escuta, mas sem uso observado' })
            continue
        }
        $alvos = @($redes + $fora)
        if ($alvos.Count -eq 0) { continue }
        $desc = if ($DescricaoPortaFw.ContainsKey($porta)) { $DescricaoPortaFw[$porta] } else { $p.Processo }
        $programa = if ($p.Caminho -and $p.Caminho -ne 'System') { $p.Caminho } else { $null }
        $nome = ('WinSecCheck - {0} - TCP {1}' -f $desc, $porta) -replace "'", ''
        $regras.Add([pscustomobject]@{ Nome = $nome; Tipo = 'Porta'; Porta = $porta; Programa = $programa; Origens = $alvos; Motivo = $motivo })
    }

    if ($redes.Count -gt 0) {
        if ($Levantamento.ImpressoraCompartilhada) {
            if (-not @($regras | Where-Object { $_.Porta -eq 445 }).Count) {
                $regras.Add([pscustomobject]@{ Nome = 'WinSecCheck - Compartilhamento de arquivos - TCP 445'; Tipo = 'Porta'; Porta = 445; Programa = $null; Origens = $redes; Motivo = 'impressora compartilhada' })
            }
            $regras.Add([pscustomobject]@{ Nome = 'WinSecCheck - Impressora compartilhada - RPC 135'; Tipo = 'RPCEPMap'; Porta = 135; Programa = $null; Origens = $redes; Motivo = 'impressora compartilhada' })
            $regras.Add([pscustomobject]@{ Nome = 'WinSecCheck - Impressora compartilhada - RPC dinamico'; Tipo = 'RPC'; Porta = 0; Programa = (Join-Path $env:SystemRoot 'System32\spoolsv.exe'); Origens = $redes; Motivo = 'impressora compartilhada' })
        }
        $regras.Add([pscustomobject]@{ Nome = 'WinSecCheck - Ping'; Tipo = 'Ping'; Porta = 0; Programa = $null; Origens = $redes; Motivo = 'teste de rede usado por varios sistemas' })
    }

    foreach ($u in @($Levantamento.UdpTerceiros | Where-Object { $_ })) {
        $alertas.Add("UDP $($u.Porta) ($($u.Processo)): verificar se outras maquinas enviam dados para ele; nao liberado automaticamente.")
    }
    # .ToArray(): @() sobre List[string] gera 'Argument types do not match' no PowerShell 5.1
    [pscustomobject]@{ Regras = $regras.ToArray(); NaoLiberadas = $nao.ToArray(); Alertas = $alertas.ToArray() }
}

# ---- Ativacao com volta automatica ----
$ArquivoAtivacaoFw = 'firewall-ativado.json'
$NomeTarefaVoltaFw = 'WinSecCheck-VoltaFirewall'
$GrupoRegrasFw = 'WinSecCheck'

# Firewall controlado por politica de dominio (GPO): a mudanca local seria ignorada ou desfeita
function Test-FirewallPorGpo {
    foreach ($perfil in 'DomainProfile', 'StandardProfile', 'PublicProfile') {
        if ($null -ne (Get-RegValor "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$perfil" 'EnableFirewall')) { return $true }
    }
    return $false
}

# Firewall de outro produto (ESET, Kaspersky...) registrado na Central de Seguranca
function Get-FirewallTerceiro {
    $p = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction SilentlyContinue |
        Where-Object { $_.displayName -and $_.displayName -notmatch 'Windows' })
    return (($p | ForEach-Object { $_.displayName }) -join ', ')
}

function Get-MotivosRecusaFirewall($Levantamento, $Proposta) {
    $m = New-Object System.Collections.Generic.List[string]
    if ($script:TipoProduto -ne 1) { $m.Add('Windows Server: a ativacao e so para estacoes. Use o WinSecServer.') }
    $dias = @($Levantamento.Dias).Count
    if ($dias -lt 5 -and -not $AceitarLevantamentoCurto) { $m.Add("Levantamento com $dias dia(s); o minimo e 5 dias distintos.") }
    if (@($Levantamento.Redes).Count -eq 0) { $m.Add('Nenhuma rede da empresa registrada no levantamento.') }
    foreach ($r in @($Proposta.Regras)) {
        foreach ($o in @($r.Origens)) {
            $ip = ($o -split '/')[0]
            if (-not (Test-IpPrivado $ip)) { $m.Add("Regra '$($r.Nome)' teria origem publica ($o).") }
        }
    }
    if (Test-FirewallPorGpo) { $m.Add('Firewall controlado por GPO de dominio: ajuste a politica no servidor de dominio.') }
    $terceiro = Get-FirewallTerceiro
    if ($terceiro) { $m.Add("Firewall de outro produto ativo ($terceiro): configure por ele.") }
    foreach ($p in @(Get-NetFirewallProfile)) {
        if ("$($p.DefaultOutboundAction)" -eq 'Block') { $m.Add("Perfil $($p.Name) bloqueia saida por padrao: ligar o firewall poderia cortar o Tactical.") }
    }
    if (Test-Path -LiteralPath (Join-Path $PastaSaida $ArquivoAtivacaoFw)) { $m.Add('Ja existe uma ativacao do WinSecCheck nesta maquina: use -Modo Desfazer antes de ativar de novo.') }
    return $m.ToArray()
}

function Remove-RegraWinSecCheck([string]$Nome) {
    Get-NetFirewallRule -DisplayName $Nome -ErrorAction SilentlyContinue |
        Where-Object { $_.Group -eq $GrupoRegrasFw } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

# Cria e confere cada liberacao. Se qualquer uma falhar, remove as ja criadas e lanca o erro.
function New-RegrasWinSecCheck($Proposta) {
    $criadas = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($r in @($Proposta.Regras)) {
            $p = @{ DisplayName = $r.Nome; Group = $GrupoRegrasFw; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'; RemoteAddress = @($r.Origens); ErrorAction = 'Stop' }
            switch ($r.Tipo) {
                'Porta'    { $p.Protocol = 'TCP'; $p.LocalPort = "$($r.Porta)"; if ($r.Programa) { $p.Program = $r.Programa } }
                'Ping'     { $p.Protocol = 'ICMPv4'; $p.IcmpType = '8' }
                'RPCEPMap' { $p.Protocol = 'TCP'; $p.LocalPort = 'RPCEPMap' }
                'RPC'      { $p.Protocol = 'TCP'; $p.LocalPort = 'RPC'; $p.Program = $r.Programa }
                default    { throw "Tipo de regra desconhecido: $($r.Tipo)" }
            }
            Remove-RegraWinSecCheck $r.Nome
            New-NetFirewallRule @p | Out-Null
            $criadas.Add($r.Nome)
            $confere = @(Get-NetFirewallRule -DisplayName $r.Nome -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $GrupoRegrasFw })
            if ($confere.Count -ne 1) { throw "Regra '$($r.Nome)' nao confere depois de criada." }
            $origens = @(($confere[0] | Get-NetFirewallAddressFilter).RemoteAddress)
            if ($origens -contains 'Any') { throw "Regra '$($r.Nome)' ficou aberta para qualquer origem." }
        }
    } catch {
        foreach ($n in $criadas) { Remove-RegraWinSecCheck $n }
        throw
    }
    return $criadas.ToArray()
}

# Tarefa do Windows que, se ninguem confirmar, repoe cada perfil exatamente como estava antes da ativacao.
function Register-VoltaFirewall([int]$Minutos, $PerfisSalvos) {
    $partes = foreach ($p in @($PerfisSalvos)) {
        if ($p.Perfil -notmatch '^(Domain|Private|Public)$' -or $p.Enabled -notmatch '^(True|False)$') { throw "Estado salvo invalido: $($p.Perfil)=$($p.Enabled)" }
        "Set-NetFirewallProfile -Profile $($p.Perfil) -Enabled $($p.Enabled)"
    }
    $cmd = if (@($partes).Count) { @($partes) -join '; ' } else { 'exit 0' }
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $acao = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$cmd`""
    $gatilho = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes($Minutos))
    $cfg = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    $quem = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $NomeTarefaVoltaFw -TaskPath '\' -Action $acao -Trigger $gatilho -Settings $cfg -Principal $quem -Force -ErrorAction Stop | Out-Null
    if (-not (Get-ScheduledTask -TaskName $NomeTarefaVoltaFw -ErrorAction SilentlyContinue)) { throw 'Tarefa de volta automatica nao foi criada.' }
}

# Desfaz uma ativacao a partir do estado salvo. Tolera o que ja foi desfeito (ex.: pela volta automatica).
function Undo-FirewallEstado($Estado) {
    foreach ($n in @($Estado.Regras)) { Remove-RegraWinSecCheck $n }
    foreach ($p in @($Estado.Perfis)) { Set-NetFirewallProfile -Profile $p.Perfil -Enabled $p.Enabled -LogBlocked $p.LogBlocked -ErrorAction SilentlyContinue }
    Unregister-ScheduledTask -TaskName $NomeTarefaVoltaFw -Confirm:$false -ErrorAction SilentlyContinue
}

function Invoke-FirewallAtivar {
    Write-Etapa 'Firewall: ativacao com volta automatica'
    $lev = Read-LevantamentoFirewall (Join-Path $PastaSaida $ArquivoLevantamentoFw)
    $prop = Get-PropostaFirewall $lev
    $motivos = @(Get-MotivosRecusaFirewall $lev $prop)
    if ($motivos.Count -gt 0) {
        foreach ($m in $motivos) { Add-Resultado 'Firewall' 'Ativacao recusada' 'Critico' $m }
        Add-Acao 'Firewall' 'Ativacao recusada: nada foi alterado'
        return 1
    }
    foreach ($r in $prop.Regras) { Write-Host "  Liberar: $($r.Nome) | origem $(@($r.Origens) -join ', ')" }
    foreach ($a in $prop.Alertas) { Write-Host "  Verificar: $a" -ForegroundColor Yellow }
    if (-not (Confirmar "Ligar o firewall com $(@($prop.Regras).Count) liberacao(oes)? Volta sozinho em $MinutosVolta min se nao for confirmado.")) {
        Add-Acao 'Firewall' 'Ativacao nao confirmada (sem -Forcar): nada foi alterado'
        return 0
    }
    $estado = [pscustomobject]@{
        Data = (Get-Date -Format 's'); Regras = @(); Confirmado = $false
        Perfis = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Perfil = "$($_.Name)"; Enabled = "$($_.Enabled)"; LogBlocked = "$($_.LogBlocked)" } })
    }
    $marca = Join-Path $PastaSaida $ArquivoAtivacaoFw
    try {
        $estado.Regras = @(New-RegrasWinSecCheck $prop)
        Register-VoltaFirewall $MinutosVolta $estado.Perfis
        $estado | Add-Member -NotePropertyName VoltaAs -NotePropertyValue ((Get-Date).AddMinutes($MinutosVolta).ToString('dd/MM/yyyy HH:mm'))
        ConvertTo-Json -InputObject $estado -Depth 4 | Set-Content -LiteralPath $marca -Encoding UTF8
        Set-DonoAdministradores $marca
        Set-NetFirewallProfile -Profile Domain, Private, Public -LogBlocked True -ErrorAction Stop
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
        if (@(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { throw 'Algum perfil nao ligou.' }
    } catch {
        Write-Host "  ERRO na ativacao: $($_.Exception.Message). Desfazendo tudo." -ForegroundColor Red
        Undo-FirewallEstado $estado
        Remove-Item -LiteralPath $marca -Force -ErrorAction SilentlyContinue
        Add-Acao 'Firewall' "Ativacao falhou e foi desfeita: $($_.Exception.Message)"
        return 1
    }
    foreach ($r in $prop.Regras) { Add-Resultado 'Firewall' "Liberado: $($r.Nome)" 'OK' "Origem $(@($r.Origens) -join ', ')" }
    Add-Resultado 'Firewall' 'Firewall ligado' 'OK' "Registro de bloqueios em %SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"
    Add-Resultado 'Firewall' 'Volta automatica' 'Alerta' "As $($estado.VoltaAs) o firewall volta ao estado anterior. Teste com os usuarios e rode -Modo FirewallConfirmar -Forcar para manter."
    Add-Acao 'Firewall' "Ativado com $(@($estado.Regras).Count) liberacao(oes); volta automatica as $($estado.VoltaAs)"
    return 0
}

function Invoke-FirewallConfirmar {
    $marca = Join-Path $PastaSaida $ArquivoAtivacaoFw
    if (-not (Test-Path -LiteralPath $marca)) { Write-Host '  Nenhuma ativacao do firewall para confirmar.' -ForegroundColor Yellow; return 1 }
    Unregister-ScheduledTask -TaskName $NomeTarefaVoltaFw -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-ScheduledTask -TaskName $NomeTarefaVoltaFw -ErrorAction SilentlyContinue) { Write-Host '  ERRO: nao foi possivel cancelar a volta automatica.' -ForegroundColor Red; return 1 }
    $estado = Get-Content -Raw -LiteralPath $marca | ConvertFrom-Json
    $estado.Confirmado = $true
    ConvertTo-Json -InputObject $estado -Depth 4 | Set-Content -LiteralPath $marca -Encoding UTF8
    Set-DonoAdministradores $marca
    Add-Acao 'Firewall' 'Ativacao confirmada: volta automatica cancelada. Para voltar: -Modo Desfazer -Forcar'
    Write-Host '  Confirmado: o firewall fica ligado. Para voltar: -Modo Desfazer -Forcar' -ForegroundColor Green
    return 0
}

# Chamado pelo -Modo Desfazer antes das otimizacoes
function Undo-FirewallAtivacao {
    $marca = Join-Path $PastaSaida $ArquivoAtivacaoFw
    if (-not (Test-Path -LiteralPath $marca)) { return }
    Write-Etapa 'Desfazer ativacao do firewall'
    if (-not (Confirmar 'Desfazer a ativacao do firewall (volta ao estado anterior)?')) { return }
    $estado = Get-Content -Raw -LiteralPath $marca | ConvertFrom-Json
    Undo-FirewallEstado $estado
    Remove-Item -LiteralPath $marca -Force
    Write-Host "  [RESTAURADO] Firewall: $(@($estado.Regras).Count) liberacao(oes) removida(s) e perfis como estavam em $($estado.Data)" -ForegroundColor Green
    Add-Acao 'Desfazer: firewall' 'Restaurado'
}

function Invoke-LevantamentoFirewall {
    Write-Etapa 'Firewall: levantamento (somente leitura)'
    Write-Host "  Observando conexoes de entrada ($AmostrasFirewall leitura(s))..." -ForegroundColor Gray
    $arquivo = Join-Path $PastaSaida $ArquivoLevantamentoFw
    $lev = Merge-LevantamentoFirewall (Read-LevantamentoFirewall $arquivo) (Get-AmostraFirewall -Amostras $AmostrasFirewall)
    Save-LevantamentoFirewall $lev $arquivo
    $prop = Get-PropostaFirewall $lev
    $dias = @($lev.Dias).Count
    $stDias = if ($dias -ge 5) { 'OK' } else { 'Info' }
    Add-Resultado 'Firewall' 'Levantamento' $stDias "$dias de 5 dia(s) minimo(s) acumulados. Redes da empresa: $(@($lev.Redes) -join ', ')"
    foreach ($r in $prop.Regras) {
        $prog = if ($r.Programa) { " | programa $($r.Programa)" } else { '' }
        Add-Resultado 'Firewall' "Liberar: $($r.Nome)" 'Info' "Origem $(@($r.Origens) -join ', ')$prog | motivo: $($r.Motivo)"
    }
    foreach ($n in $prop.NaoLiberadas) { Add-Resultado 'Firewall' "Nao liberar: TCP $($n.Porta) ($($n.Processo))" 'Info' $n.Motivo }
    foreach ($a in $prop.Alertas) { Add-Resultado 'Firewall' 'Verificar' 'Alerta' $a }
    $perfis = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '
    Add-Resultado 'Firewall' 'Situacao atual' 'Info' "$perfis. Nada foi alterado. Depois de 5 dias: -Modo FirewallAtivar -Forcar"
}

function Invoke-Correcao([string]$Id) {
    $ErrorActionPreference = 'Stop'
    switch -Regex ($Id) {
        '^DefenderTempoReal$'   { Set-MpPreference -DisableRealtimeMonitoring $false; break }
        '^DefenderAssinaturas$' { Update-MpSignature; break }
        '^DefenderVarredura$'   { Write-Host '  Varredura rapida em andamento...'; Start-MpScan -ScanType QuickScan; break }
        '^DefenderPUA$'         { Set-MpPreference -PUAProtection Enabled; break }
        # Ligar o firewall sem liberacoes para (banco, pastas, equipamentos). So pelo fluxo seguro.
        '^Firewall$'            { Add-Acao 'Firewall' 'Nao ligado automaticamente: use -Modo Firewall (levantamento) e depois -Modo FirewallAtivar -Forcar'; break }
        '^WindowsUpdate$'       { Install-AtualizacoesWindows; break }
        '^UAC$' {
            $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            Set-RegValor $pol 'EnableLUA' 1
            Set-RegValor $pol 'ConsentPromptBehaviorAdmin' 5
            break
        }
        '^SMB1$' {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
            Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null
            break
        }
        '^PSv2$'      { Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart | Out-Null; break }
        '^Convidado$' { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser; break }
        '^AutoRun$'   { Set-RegValor 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255; break }
        '^RDPNLA$'    { Set-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1; break }
        '^WDigest$'   { Set-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0; break }
        '^LimpezaTemp$' { Clear-ArquivosTemporarios; break }
        '^PlanoEnergia$'   { Set-PlanoEnergia; break }
        '^EfeitosVisuais$' { Set-EfeitosVisuaisDesempenho; break }
        '^Inicializacao$'  { Invoke-OtimizarInicializacao; break }
        '^OtimizarDisco$'  { Optimize-Discos; break }
        '^DefenderCPU$'    { Set-DefenderCargaCPU; break }
        '^Pagefile$'       { Set-PagefileAutomatico; break }
        '^PoliticasMemoria$' { Set-PoliticasMemoria; break }
        '^ServicosFundo$'    { Set-ServicosFundo; break }
        '^Servico:(.+)$' {
            $n = $Matches[1]
            Set-Service -Name $n -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name $n
            break
        }
        default { throw "Correcao desconhecida: $Id" }
    }
}

function Invoke-Correcoes {
    param([ValidateSet('Todos', 'Seguranca', 'Desempenho')][string]$Escopo = 'Todos')
    Write-Etapa "Aplicando correcoes ($Escopo)"
    $pendentes = $script:Resultados | Where-Object {
                     $_.Correcao -and $_.Status -in 'Alerta', 'Critico' -and (
                         $Escopo -eq 'Todos' -or
                         ($Escopo -eq 'Desempenho' -and $_.Correcao -in $IdsDesempenho) -or
                         ($Escopo -eq 'Seguranca' -and ($_.Correcao -notin $IdsDesempenho -or $_.Correcao -eq 'LimpezaTemp'))
                     )
                 } |
                 Sort-Object @{ e = { if ($_.Status -eq 'Critico') { 0 } else { 1 } } } |
                 Group-Object Correcao | ForEach-Object { $_.Group[0] }
    if (-not $pendentes) { Write-Host '  Nada a corrigir automaticamente.' -ForegroundColor Green; return }

    foreach ($r in $pendentes) {
        if (-not (Confirmar "Corrigir '$($r.Item)' ($($r.Detalhe))?")) { Add-Acao $r.Item 'Ignorado pelo usuario'; continue }
        try {
            Invoke-Correcao $r.Correcao
            Write-Host "  [CORRIGIDO] $($r.Item)" -ForegroundColor Green
            Add-Acao $r.Item 'Corrigido'
        } catch {
            Write-Host "  [FALHA] $($r.Item): $($_.Exception.Message)" -ForegroundColor Red
            Add-Acao $r.Item "Falha: $($_.Exception.Message)"
        }
    }
    Save-Desfazer
}

function Remove-Bloatware {
    Write-Etapa 'Remocao de bloatware'
    $pacotes = @(Get-BloatwareInstalado)
    if ($pacotes.Count -eq 0) { Write-Host '  Nenhum aplicativo indesejado encontrado.' -ForegroundColor Green }
    else {
        $pacotes | ForEach-Object { Write-Host "  - $($_.Name)" }
        if (Confirmar "Remover estes $($pacotes.Count) aplicativos de TODOS os usuarios?") {
            foreach ($p in $pacotes) {
                try {
                    Get-AppxPackage -AllUsers -Name $p.Name | Remove-AppxPackage -AllUsers -ErrorAction Stop
                    Write-Host "  [REMOVIDO] $($p.Name)" -ForegroundColor Green
                    Add-Acao "Remover $($p.Name)" 'Removido'
                } catch {
                    try {
                        Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop
                        Add-Acao "Remover $($p.Name)" 'Removido (usuario atual)'
                    } catch {
                        Write-Host "  [FALHA] $($p.Name): $($_.Exception.Message)" -ForegroundColor Red
                        Add-Acao "Remover $($p.Name)" "Falha: $($_.Exception.Message)"
                    }
                }
            }
        }
    }

    # Pacotes provisionados = reinstalados automaticamente para novos usuarios
    $prov = @(Get-AppxProvisionedPackage -Online | Where-Object {
        $d = $_.DisplayName
        ($BloatwareAppx | Where-Object { $d -like $_ }) -and -not ($AppxProtegidos | Where-Object { $d -like $_ })
    })
    if ($prov.Count -gt 0 -and ($IncluirProvisionados -or (Confirmar "Remover tambem $($prov.Count) pacote(s) provisionado(s) (impede reinstalacao em novos usuarios)?"))) {
        foreach ($p in $prov) {
            try {
                Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null
                Add-Acao "Desprovisionar $($p.DisplayName)" 'Removido'
            } catch { Add-Acao "Desprovisionar $($p.DisplayName)" "Falha: $($_.Exception.Message)" }
        }
        Write-Host '  Provisionados removidos.' -ForegroundColor Green
    }

    # Impede que o Windows reinstale apps patrocinados
    Set-RegValor 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableWindowsConsumerFeatures' 1
    Add-Acao 'Bloquear apps patrocinados' 'Politica aplicada'

    $w32 = @(Get-Win32Suspeitos)
    if ($w32.Count -gt 0) {
        Write-Host "`n  Programas tradicionais para revisar (Configuracoes > Aplicativos):" -ForegroundColor Yellow
        $w32 | ForEach-Object { Write-Host "  - $($_.DisplayName)" -ForegroundColor Yellow }
    }
}

function Repair-Sistema {
    Write-Etapa 'Reparo do sistema (DISM + SFC) - pode levar 15-30 min'
    if (-not (Confirmar 'Executar DISM e SFC agora?')) { return }
    DISM.exe /Online /Cleanup-Image /RestoreHealth
    Add-Acao 'DISM RestoreHealth' "Codigo de saida $LASTEXITCODE"
    sfc.exe /scannow
    Add-Acao 'SFC scannow' "Codigo de saida $LASTEXITCODE"
}

# =====================================================================
#  RELATORIO
# =====================================================================
function Export-Relatorio {
    $os = Get-CimInstance Win32_OperatingSystem
    $nota = Get-Nota
    $notaDes = Get-Nota -Desempenho
    $cor = { param($n) if ($n -ge 80) { '#2e7d32' } elseif ($n -ge 50) { '#ef6c00' } else { '#c62828' } }
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }

    $blocoNotas = "<div class='notas'>"
    if (-not $script:AuditoriaParcial) { $blocoNotas += "<div>Seguranca<span class='nota' style='color:$(& $cor $nota)'>$nota/100</span></div>" }
    $blocoNotas += "<div>Desempenho<span class='nota' style='color:$(& $cor $notaDes)'>$notaDes/100</span></div></div>"
    if ($script:Hardware) { $blocoNotas += "<div class='sub'>$(& $enc $script:Hardware)</div>" }

    $tabProc = ''
    if ($script:Medicao -and $script:Medicao.Processos) {
        $lp = foreach ($p in ($script:Medicao.Processos | Sort-Object RAMMB -Descending | Select-Object -First 10)) {
            "<tr><td>$(& $enc $p.Processo)</td><td>$($p.Instancias)</td><td>$($p.CPU)%</td><td>$($p.RAMMB) MB</td></tr>"
        }
        $tabProc = "<h2>Processos que mais consomem memoria (no momento da medicao)</h2><table><tr><th>Processo</th><th>Instancias</th><th>CPU</th><th>Memoria</th></tr>$($lp -join '')</table>"
    }
    $tabIni = ''
    if ($script:Inicializacao) {
        $li = foreach ($i in ($script:Inicializacao | Sort-Object @{ e = { -not $_.Ativo } }, Nome)) {
            $sit = if (-not $i.Ativo) { 'Desativado' } elseif ($i.Essencial) { 'Ativo (essencial)' } elseif ($i.Dispensavel) { 'Ativo (dispensavel)' } else { 'Ativo' }
            $cls = if ($i.Ativo -and $i.Dispensavel) { 'Alerta' } elseif (-not $i.Ativo) { 'OK' } else { 'Info' }
            $mem = if ($i.MemoriaMB) { "$($i.MemoriaMB) MB" } else { '' }
            "<tr class='$cls'><td>$(& $enc $i.Nome)</td><td>$sit</td><td>$(& $enc $i.Escopo)</td><td>$mem</td><td>$(& $enc $i.Comando)</td></tr>"
        }
        $tabIni = "<h2>Programas na inicializacao</h2><table><tr><th>Programa</th><th>Situacao</th><th>Escopo</th><th>Memoria</th><th>Comando</th></tr>$($li -join '')</table>"
    }

    $linhas = foreach ($r in $script:Resultados) {
        "<tr class='$($r.Status)'><td>$(& $enc $r.Categoria)</td><td>$(& $enc $r.Item)</td><td><b>$($r.Status)</b></td><td>$(& $enc $r.Detalhe)</td></tr>"
    }
    $acoes = foreach ($a in $script:Acoes) {
        "<tr><td>$($a.Hora)</td><td>$(& $enc $a.Acao)</td><td>$(& $enc $a.Resultado)</td></tr>"
    }
    $tabAcoes = if ($acoes) { "<h2>Acoes executadas</h2><table><tr><th>Hora</th><th>Acao</th><th>Resultado</th></tr>$($acoes -join '')</table>" } else { '' }

    $html = @"
<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>WinSecCheck - $env:COMPUTERNAME</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#f5f6f8;color:#222}
h1{margin-bottom:4px}.sub{color:#666;margin-bottom:20px}
.notas{display:flex;gap:32px;margin-bottom:8px}.nota{display:block;font-size:42px;font-weight:700}
table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:24px}
th,td{padding:8px 10px;border-bottom:1px solid #e3e3e3;text-align:left;vertical-align:top;font-size:14px}
th{background:#263238;color:#fff}
tr.Critico td{background:#ffebee}tr.Alerta td{background:#fff8e1}tr.OK td{background:#f1f8e9}
h2{margin-top:28px}
</style></head><body>
<h1>Relatorio de Seguranca e Desempenho - $env:COMPUTERNAME</h1>
<div class="sub">$($os.Caption) build $($os.BuildNumber) | Usuario: $env:USERNAME | $(Get-Date -Format 'dd/MM/yyyy HH:mm') | WinSecCheck $Versao</div>
$blocoNotas
<h2>Verificacoes</h2>
<table><tr><th>Categoria</th><th>Item</th><th>Status</th><th>Detalhe</th></tr>$($linhas -join '')</table>
$tabAcoes
$tabProc
$tabIni
</body></html>
"@
    $arqHtml = Join-Path $PastaSaida "relatorio_${env:COMPUTERNAME}_$Carimbo.html"
    $arqCsv  = Join-Path $PastaSaida "relatorio_${env:COMPUTERNAME}_$Carimbo.csv"
    $html | Out-File -FilePath $arqHtml -Encoding utf8
    $script:Resultados | Export-Csv -Path $arqCsv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Host "`nRelatorio: $arqHtml" -ForegroundColor Cyan
    Write-Host "CSV:       $arqCsv" -ForegroundColor Cyan
    Write-Host "Log:       $ArquivoLog" -ForegroundColor Cyan
    return $arqHtml
}

# =====================================================================
#  MENU E EXECUCAO
# =====================================================================
function Show-Menu {
    do {
        Write-Host @"

 ============================================
   WinSecCheck - Seguranca, Desempenho e Limpeza
 ============================================
  1. Auditoria completa (somente leitura)
  2. Auditoria + corrigir problemas de seguranca
  3. Diagnostico de lentidao + otimizar desempenho
  4. Remover aplicativos indesejados
  5. Limpeza avancada (temporarios, caches, Windows Update)
  6. Otimizar discos (TRIM no SSD / desfragmentar HD)
  7. Varredura rapida do Defender
  8. Reparar sistema (DISM + SFC)
  9. Instalar atualizacoes do Windows
 10. Desfazer otimizacoes de desempenho
 11. Executar TUDO (2 + 3 + 4 + 5)
  0. Sair
"@ -ForegroundColor White
        $op = Read-Host 'Escolha'
        try {
            switch ($op) {
                '1'  { Invoke-Auditoria; Invoke-Item (Export-Relatorio) }
                '2'  { Invoke-Auditoria; New-PontoRestauracao; Invoke-Correcoes -Escopo Seguranca; Write-Host "`nReauditando..."; Invoke-Auditoria; Invoke-Item (Export-Relatorio) }
                '3'  { $rel = Invoke-OtimizacaoDesempenho; Invoke-Item ($rel | Select-Object -Last 1) }
                '4'  { New-PontoRestauracao; Remove-Bloatware }
                '5'  { Clear-ArquivosTemporarios }
                '6'  { Optimize-Discos; Save-Desfazer }
                '7'  { Write-Host 'Executando varredura...'; Update-MpSignature -ErrorAction SilentlyContinue; Start-MpScan -ScanType QuickScan; Write-Host 'Concluida.' -ForegroundColor Green }
                '8'  { Repair-Sistema }
                '9'  { Install-AtualizacoesWindows }
                '10' { Undo-Otimizacoes }
                '11' {
                    Invoke-Auditoria; New-PontoRestauracao; Invoke-Correcoes -Escopo Todos; Remove-Bloatware
                    if (-not $script:LimpezaFeita) { Clear-ArquivosTemporarios }
                    Write-Host "`nReauditando..."; Invoke-Auditoria; Invoke-Item (Export-Relatorio)
                }
                '0' { }
                default { Write-Host 'Opcao invalida.' -ForegroundColor Red }
            }
        } catch { Write-Host "Erro: $($_.Exception.Message)" -ForegroundColor Red }
    } while ($op -ne '0')
}

# Testes (Pester): com WINSECCHECK_TESTE=1 o script so define funcoes e configuracao.
if ($env:WINSECCHECK_TESTE -eq '1') { return }

# Uma execucao por vez: o Tactical ja repetiu comandos, e duas execucoes juntas misturam medicoes
# e registros de Desfazer. A segunda termina na hora, sem alterar nada (codigo 3).
$script:Trava = $null
$temTrava = $false
try {
    $script:Trava = New-Object System.Threading.Mutex($false, 'Global\WinSecCheck')
    try { $temTrava = $script:Trava.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $temTrava = $true }
} catch { $temTrava = $true }   # sem permissao para a trava global: segue como antes
if (-not $temTrava) {
    Write-Host "WinSecCheck $Versao | modo: $Modo | $env:COMPUTERNAME" -ForegroundColor Cyan
    Write-Host 'Ja existe uma execucao do WinSecCheck em andamento nesta maquina. Esta foi encerrada sem alterar nada; veja o resultado da outra no History do Tactical.' -ForegroundColor Yellow
    exit 3
}

Start-Transcript -Path $ArquivoLog -Append | Out-Null
try {
    Write-Host "WinSecCheck $Versao | modo: $Modo | $env:COMPUTERNAME" -ForegroundColor Cyan
    if ($Modo -eq 'Menu' -and $script:ComoSystem) {
        Write-Host 'Executando como SYSTEM: o menu precisa de um usuario. Use -Modo Auditoria, ou -Modo Desempenho/Corrigir/Completo com -Forcar.' -ForegroundColor Red
        $script:CodigoSaida = 2
    }
    if ($script:CodigoSaida -eq 0) { switch ($Modo) {
        'Menu'      { Show-Menu }
        'Auditoria' { Invoke-Auditoria; [void](Export-Relatorio) }
        'Firewall'  { Invoke-LevantamentoFirewall; [void](Export-Relatorio) }
        'Corrigir'  {
            $esc = if ($OtimizarDesempenho) { 'Todos' } else { 'Seguranca' }
            Invoke-Auditoria; New-PontoRestauracao; Invoke-Correcoes -Escopo $esc
            if ($RemoverBloatware) { Remove-Bloatware }
            $script:SegundosMedicaoForcado = 10
            try { Invoke-Auditoria } finally { $script:SegundosMedicaoForcado = $null }
            [void](Export-Relatorio)
        }
        'Completo'  {
            Invoke-Auditoria; New-PontoRestauracao; Invoke-Correcoes -Escopo Todos
            Remove-Bloatware
            if (-not $script:LimpezaFeita) { Clear-ArquivosTemporarios }
            $script:SegundosMedicaoForcado = 10
            try { Invoke-Auditoria } finally { $script:SegundosMedicaoForcado = $null }
            [void](Export-Relatorio)
        }
        'Desempenho' { [void](Invoke-OtimizacaoDesempenho) }
        'Otimizar'   { [void](Invoke-Otimizar) }
        'Desfazer'   { Undo-FirewallAtivacao; Undo-Otimizacoes }
        'FirewallAtivar'    { $script:CodigoSaida = Invoke-FirewallAtivar; [void](Export-Relatorio) }
        'FirewallConfirmar' { $script:CodigoSaida = Invoke-FirewallConfirmar; [void](Export-Relatorio) }
    } }
} catch {
    Write-Host "ERRO: $($_.Exception.Message) (linha $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim()))" -ForegroundColor Red
    Add-Acao 'Execucao' "Interrompida: $($_.Exception.Message)"
    if ($script:Desfazer.Count -gt 0) { Save-Desfazer }   # guarda o que ja foi alterado, para poder desfazer
    $script:CodigoSaida = 1
} finally {
    Stop-Transcript | Out-Null
    if ($temTrava -and $script:Trava) { try { $script:Trava.ReleaseMutex() } catch {} }
}
exit $script:CodigoSaida
