BeforeAll {
    $env:WINSECCHECK_TESTE = '1'
    $script:Saida = Join-Path $TestDrive 'saida'
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'WinSecCheck.ps1') -PastaSaida $script:Saida
}

Describe 'Ajuste bloqueado pelo Windows nao trava os outros' {
    BeforeEach { $script:Desfazer.Clear() }

    It 'a politica dos Widgets (protegida pelo UCPD) e opcional e nao conta como pendente' {
        ($PoliticasMemoria | Where-Object Nome -eq 'AllowNewsAndInterests').Opcional | Should -BeTrue
        Mock Get-RegValor { $null }
        $pend = @(Get-PoliticasPendentes)
        ($pend | Where-Object Nome -eq 'AllowNewsAndInterests') | Should -BeNullOrEmpty
        $pend.Count | Should -BeGreaterThan 3
    }

    It 'uma politica negada (opcional) nao impede as demais e nao vira falha' {
        $script:Gravadas = New-Object System.Collections.Generic.List[string]
        Mock Get-RegValor { $null }
        Mock Set-RegValorComBackup {
            if ($Nome -eq 'AllowNewsAndInterests') { throw [System.UnauthorizedAccessException]::new('Tentativa de execucao de uma operacao nao autorizada.') }
            $script:Gravadas.Add($Nome)
        }
        { Set-PoliticasMemoria 6>$null } | Should -Not -Throw
        $script:Gravadas | Should -Contain 'DisableAIDataAnalysis'
        $script:Gravadas | Should -Contain 'DODownloadMode'
    }

    It 'uma politica obrigatoria negada: aplica as outras e so depois avisa qual falhou' {
        $script:Gravadas = New-Object System.Collections.Generic.List[string]
        Mock Get-RegValor { $null }
        Mock Set-RegValorComBackup {
            if ($Nome -eq 'DisableAIDataAnalysis') { throw [System.UnauthorizedAccessException]::new('negado') }
            $script:Gravadas.Add($Nome)
        }
        { Set-PoliticasMemoria 6>$null } | Should -Throw '*Recall*'
        $script:Gravadas | Should -Contain 'DODownloadMode'
    }

    It 'o Desfazer so registra o que foi gravado de fato' {
        Mock Set-RegValor { throw [System.UnauthorizedAccessException]::new('negado') }
        { Set-RegValorComBackup 'HKCU:\Software\LionsTeste222' 'X' 1 } | Should -Throw
        @($script:Desfazer).Count | Should -Be 0
    }
}

Describe 'Melhorias vindas da pesquisa' {
    It 'politica <Nome> = <Valor>' -TestCases @(
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Nome = 'DisableWindowsConsumerFeatures'; Valor = 1 },
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Nome = 'EnableActivityFeed'; Valor = 0 },
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Nome = 'PublishUserActivities'; Valor = 0 },
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Nome = 'UploadUserActivities'; Valor = 0 },
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo'; Nome = 'DisabledByGroupPolicy'; Valor = 1 }
    ) {
        param($Caminho, $Nome, $Valor)
        $p = $PoliticasMemoria | Where-Object { $_.Nome -eq $Nome }
        $p | Should -Not -BeNullOrEmpty
        $p.Caminho | Should -Be $Caminho
        $p.Valor | Should -Be $Valor
    }

    It 'o painel de Widgets sai junto com os apps indesejados (funciona mesmo com o UCPD)' {
        $BloatwareAppx | Should -Contain 'MicrosoftWindows.Client.WebExperience'
        ($AppxProtegidos | Where-Object { 'MicrosoftWindows.Client.WebExperience' -like $_ }) | Should -BeNullOrEmpty
    }

    It 'a entrada do Edge na inicializacao nao conta como ativa quando a politica do Edge ja esta aplicada' {
        Mock Get-RegValor -ParameterFilter { $Nome -eq 'StartupBoostEnabled' } { 0 }
        Test-ControladoPorPolitica 'MicrosoftEdgeAutoLaunch_59E618FA020DDD73F541BAFA6176B65C' | Should -BeTrue
        Test-ControladoPorPolitica 'OneDrive' | Should -BeFalse
    }

    It 'sem a politica do Edge, a entrada continua sendo tratada normalmente' {
        Mock Get-RegValor -ParameterFilter { $Nome -eq 'StartupBoostEnabled' } { $null }
        Test-ControladoPorPolitica 'MicrosoftEdgeAutoLaunch_59E618FA020DDD73F541BAFA6176B65C' | Should -BeFalse
    }
}
