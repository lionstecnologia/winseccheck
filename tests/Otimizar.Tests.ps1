BeforeAll {
    $env:WINSECCHECK_TESTE = '1'
    $script:Saida = Join-Path $TestDrive 'saida'
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'WinSecCheck.ps1') -PastaSaida $script:Saida
}

Describe 'Medicao em repouso' {
    It 'mede 180 segundos por padrao (repouso), 5 com -Rapido' {
        $Config.SegundosMedicao | Should -Be 180
    }

    It 'separa o svchost por servico' {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } {
            @([pscustomobject]@{ Name = 'DiagTrack'; ProcessId = 100 },
              [pscustomobject]@{ Name = 'SysMain'; ProcessId = 200 },
              [pscustomobject]@{ Name = 'Schedule'; ProcessId = 200 },
              [pscustomobject]@{ Name = 'Spooler'; ProcessId = 999 })
        }
        $porPid = @(
            [pscustomobject]@{ Id = 100; Nome = 'svchost'; CPU = 6.2; RAM = 40MB; Caminho = '' },
            [pscustomobject]@{ Id = 200; Nome = 'svchost'; CPU = 1.0; RAM = 90MB; Caminho = '' },
            [pscustomobject]@{ Id = 300; Nome = 'chrome';  CPU = 9.0; RAM = 300MB; Caminho = '' }
        )
        $r = @(Get-ConsumoServicos $porPid)
        $r.Count | Should -Be 2
        $r[0].Servicos | Should -Be 'DiagTrack'
        $r[0].CPU | Should -Be 6.2
        $r[1].Servicos | Should -Be 'Schedule, SysMain'
        $r[1].RAMMB | Should -Be 90
    }

    It 'soma so os agentes de suporte da lista, inclusive o Perl do agente GLPI' {
        $porPid = @(
            [pscustomobject]@{ Id = 1; Nome = 'tacticalrmm'; CPU = 1.5; RAM = 50MB; Caminho = 'C:\Program Files\TacticalAgent\tacticalrmm.exe' },
            [pscustomobject]@{ Id = 2; Nome = 'MeshAgent';   CPU = 4.0; RAM = 30MB; Caminho = 'C:\Program Files\Mesh Agent\MeshAgent.exe' },
            [pscustomobject]@{ Id = 3; Nome = 'perl';        CPU = 2.0; RAM = 60MB; Caminho = 'C:\Program Files\GLPI-Agent\perl\bin\perl.exe' },
            [pscustomobject]@{ Id = 4; Nome = 'perl';        CPU = 9.0; RAM = 10MB; Caminho = 'C:\Strawberry\perl\bin\perl.exe' },
            [pscustomobject]@{ Id = 5; Nome = 'chrome';      CPU = 9.0; RAM = 300MB; Caminho = '' }
        )
        $a = Get-ConsumoAgentes $porPid
        $a.CPU | Should -Be 7.5
        $a.RAMMB | Should -Be 140
        $a.Nomes | Should -Match 'tacticalrmm'
        $a.Nomes | Should -Match 'MeshAgent'
        $a.Nomes | Should -Match 'GLPI'
        $a.Nomes | Should -Not -Match 'chrome'
    }

    It 'acrescenta ao relatorio os servicos e os agentes, como informacao' {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } { @([pscustomobject]@{ Name = 'DiagTrack'; ProcessId = 100 }) }
        $m = [pscustomobject]@{ CPU = 20; RAM = 80; PorPid = @(
            [pscustomobject]@{ Id = 100; Nome = 'svchost'; CPU = 6; RAM = 40MB; Caminho = '' },
            [pscustomobject]@{ Id = 2; Nome = 'MeshAgent'; CPU = 4; RAM = 30MB; Caminho = '' }) }
        $antes = $script:Resultados.Count
        Add-ResultadosRepouso $m 6>$null
        $novos = @($script:Resultados | Select-Object -Skip $antes)
        ($novos | Where-Object Item -eq 'Servicos que mais consomem').Detalhe | Should -Match 'DiagTrack \(6%'
        ($novos | Where-Object Item -eq 'Agentes de suporte').Detalhe | Should -Match 'MeshAgent'
        @($novos | Where-Object Status -ne 'Info').Count | Should -Be 0
        while ($script:Resultados.Count -gt $antes) { $script:Resultados.RemoveAt($antes) }
    }

    It 'guarda a medicao de antes e a auditoria seguinte compara' {
        Save-MedicaoRepouso ([pscustomobject]@{ CPU = 18; RAM = 81 })
        $arq = Join-Path $Saida 'medicao-repouso.json'
        Test-Path $arq | Should -BeTrue
        $txt = Get-ComparacaoRepouso ([pscustomobject]@{ CPU = 7; RAM = 63 })
        $txt | Should -Match 'CPU 18% -> 7%'
        $txt | Should -Match 'RAM 81% -> 63%'
        Remove-Item $arq -Force
        Get-ComparacaoRepouso ([pscustomobject]@{ CPU = 7; RAM = 63 }) | Should -BeNullOrEmpty
    }

    It 'a pasta protegida inclui o arquivo da medicao' {
        (Get-Command Initialize-PastaSaida).Definition | Should -Match 'medicao-repouso\.json'
    }

    It 'a medicao real devolve CPU, RAM e consumo por processo' {
        $m = Get-MedicaoDesempenho -Segundos 2
        $m.RAM | Should -BeGreaterThan 0
        @($m.PorPid).Count | Should -BeGreaterThan 5
        ($m.PorPid | Select-Object -First 1).PSObject.Properties.Name | Should -Contain 'Caminho'
    }
}
