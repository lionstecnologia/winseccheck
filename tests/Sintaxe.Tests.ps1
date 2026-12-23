#Requires -Modules Pester
# Verificacoes estaticas de todos os scripts do repositorio.

BeforeDiscovery {
    $raiz = Split-Path $PSScriptRoot -Parent
    $script:Arquivos = Get-ChildItem -Path $raiz -Filter '*.ps1' -Recurse |
        Where-Object { $_.FullName -notmatch '\\tests\\' -and $_.FullName -notmatch '\\\.superpowers\\' } |
        ForEach-Object { @{ Nome = $_.FullName.Substring($raiz.Length + 1); Caminho = $_.FullName } }
}

BeforeAll {
    $script:Raiz = Split-Path $PSScriptRoot -Parent
    $script:Config = Join-Path $script:Raiz 'PSScriptAnalyzerSettings.psd1'
}

Describe 'Scripts do repositorio' {
    It 'sem erros de sintaxe: <Nome>' -TestCases $Arquivos {
        param($Nome, $Caminho)
        $erros = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($Caminho, [ref]$null, [ref]$erros)
        ($erros | ForEach-Object { "linha $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ' | Should -BeNullOrEmpty
    }

    It 'somente ASCII: <Nome>' -TestCases $Arquivos {
        param($Nome, $Caminho)
        $bytes = [IO.File]::ReadAllBytes($Caminho)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }

    It 'PSScriptAnalyzer sem severidade Error: <Nome>' -TestCases $Arquivos {
        param($Nome, $Caminho)
        $achados = Invoke-ScriptAnalyzer -Path $Caminho -Settings $Config -Severity Error
        ($achados | ForEach-Object { "linha $($_.Line): $($_.RuleName) $($_.Message)" }) -join '; ' | Should -BeNullOrEmpty
    }
}

Describe 'Guarda de teste do WinSecCheck' {
    It 'com WINSECCHECK_TESTE=1 so define funcoes e nao inicia o log' {
        $pasta = Join-Path $TestDrive 'guarda'
        $alvo = Join-Path $Raiz 'WinSecCheck.ps1'
        $cmd = "`$env:WINSECCHECK_TESTE='1'; . '$alvo' -PastaSaida '$pasta'; if (Get-Command Get-PerfisCarregados -ErrorAction SilentlyContinue) { exit 0 } else { exit 5 }"
        $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', $cmd -PassThru -WindowStyle Hidden
        $null = $p.Handle   # sem isto o ExitCode pode vir vazio
        if (-not $p.WaitForExit(120000)) { $p.Kill(); throw 'script nao parou em 120 s (guarda ausente?)' }
        $p.ExitCode | Should -Be 0
        @(Get-ChildItem $pasta -Filter 'log_*.txt' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
}
