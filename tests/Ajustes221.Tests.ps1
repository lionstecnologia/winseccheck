BeforeAll {
    $env:WINSECCHECK_TESTE = '1'
    $script:Raiz = Split-Path $PSScriptRoot -Parent
    $script:Alvo = Join-Path $Raiz 'WinSecCheck.ps1'
    $script:Saida = Join-Path $TestDrive 'saida'
    . $Alvo -PastaSaida $script:Saida
}

Describe 'Fim do suporte do Windows (datas oficiais da Microsoft)' {
    It '<Caso>' -TestCases @(
        @{ Caso = 'Windows 10 Pro';                       Caption = 'Microsoft Windows 10 Pro';                     Build = 19045; Edicao = 'Professional';   Fim = '2025-10-14' },
        @{ Caso = 'Windows 10 IoT Enterprise LTSC 2021';  Caption = 'Microsoft Windows 10 IoT Enterprise LTSC';     Build = 19044; Edicao = 'IoTEnterpriseS'; Fim = '2032-01-13' },
        @{ Caso = 'Windows 10 Enterprise LTSC 2021';      Caption = 'Microsoft Windows 10 Enterprise LTSC';         Build = 19044; Edicao = 'EnterpriseS';    Fim = '2027-01-12' },
        @{ Caso = 'Windows 10 Enterprise LTSC 2019';      Caption = 'Microsoft Windows 10 Enterprise LTSC';         Build = 17763; Edicao = 'EnterpriseS';    Fim = '2029-01-09' },
        @{ Caso = 'Windows 10 IoT Enterprise LTSC 2019';  Caption = 'Microsoft Windows 10 IoT Enterprise LTSC';     Build = 17763; Edicao = 'IoTEnterpriseS'; Fim = '2029-01-09' },
        @{ Caso = 'Windows 10 Enterprise LTSB 2016';      Caption = 'Microsoft Windows 10 Enterprise LTSB';         Build = 14393; Edicao = 'EnterpriseS';    Fim = '2026-10-13' }
    ) {
        param($Caso, $Caption, $Build, $Edicao, $Fim)
        (Get-FimSuporteWindows $Caption $Build $Edicao).ToString('yyyy-MM-dd') | Should -Be $Fim
    }

    It 'Windows 11 nao e avaliado aqui (sem data)' {
        Get-FimSuporteWindows 'Microsoft Windows 11 Pro' 26100 'Professional' | Should -BeNullOrEmpty
    }

    It 'mensagem: <Caso>' -TestCases @(
        @{ Caso = 'encerrado';           Fim = '2025-10-14'; Status = 'Alerta'; Texto = 'encerrou o suporte em 14/10/2025' },
        @{ Caso = 'termina em breve';    Fim = '2027-01-12'; Status = 'Alerta'; Texto = 'termina em 12/01/2027' },
        @{ Caso = 'longe do fim';        Fim = '2032-01-13'; Status = 'OK';     Texto = 'ate 13/01/2032' }
    ) {
        param($Caso, $Fim, $Status, $Texto)
        $r = Get-AvaliacaoSuporte ([datetime]$Fim) ([datetime]'2026-12-29')
        $r.Status | Should -Be $Status
        $r.Texto | Should -Match ([regex]::Escape($Texto))
    }
}

Describe 'Uma execucao por vez' {
    It 'uma segunda execucao termina na hora com codigo 3, sem alterar nada' {
        $trava = New-Object System.Threading.Mutex($false, 'Global\WinSecCheck')
        [void]$trava.WaitOne(0)
        try {
            $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $env:WINSECCHECK_TESTE = $null
            $out = & $ps -NoProfile -ExecutionPolicy Bypass -File $Alvo -Modo Auditoria -Rapido -PastaSaida (Join-Path $TestDrive 'dupla') 2>&1 | Out-String
            $codigo = $LASTEXITCODE
            $env:WINSECCHECK_TESTE = '1'
            $codigo | Should -Be 3
            $out | Should -Match 'execucao do WinSecCheck em andamento'
            @(Get-ChildItem (Join-Path $TestDrive 'dupla') -Filter 'relatorio_*' -ErrorAction SilentlyContinue).Count | Should -Be 0
        } finally { $trava.ReleaseMutex(); $trava.Dispose(); $env:WINSECCHECK_TESTE = '1' }
    }

    It 'o runbook explica o codigo 3' {
        Get-Content -Raw (Join-Path $Raiz 'docs\tactical.md') | Should -Match '`3`'
    }
}
