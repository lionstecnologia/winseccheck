# Executa a suite de testes (CI e release). Windows PowerShell 5.1.
# Cada teste que falha vira uma anotacao ::error no GitHub Actions.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$versaoPester = '5.6.1'
$versaoAnalyzer = '1.23.0'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser | Out-Null
}
foreach ($m in @(@{ N = 'Pester'; V = $versaoPester }, @{ N = 'PSScriptAnalyzer'; V = $versaoAnalyzer })) {
    if (-not (Get-Module -ListAvailable -Name $m.N | Where-Object { $_.Version -eq [version]$m.V })) {
        Install-Module -Name $m.N -RequiredVersion $m.V -Force -SkipPublisherCheck -Scope CurrentUser -Repository PSGallery
    }
    Import-Module -Name $m.N -RequiredVersion $m.V -Force
}

$cfg = New-PesterConfiguration
$cfg.Run.Path = $PSScriptRoot
$cfg.Run.Exit = $false
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = 'Detailed'
$res = Invoke-Pester -Configuration $cfg

foreach ($t in $res.Failed) {
    $arquivo = ''
    if ($t.ScriptBlock -and $t.ScriptBlock.File) { $arquivo = (Resolve-Path -Relative $t.ScriptBlock.File) -replace '^\.\\', '' -replace '\\', '/' }
    $msg = ($t.ErrorRecord | Select-Object -First 1 | ForEach-Object { $_.Exception.Message }) -replace "`r?`n", ' '
    Write-Output "::error file=$arquivo::$($t.ExpandedPath): $msg"
}
foreach ($c in $res.Containers | Where-Object { $_.Result -eq 'Failed' -and $_.ErrorRecord }) {
    Write-Output "::error::Falha ao carregar $($c.Item): $($c.ErrorRecord[0].Exception.Message -replace "`r?`n", ' ')"
}

Write-Output "Testes: $($res.PassedCount) ok, $($res.FailedCount) falharam, $($res.SkippedCount) ignorados"
if ($res.FailedCount -gt 0 -or $res.Result -ne 'Passed') { exit 1 }
exit 0
