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

Describe 'Otimizacoes novas' {
    BeforeAll {
        $script:Texto = Get-Content -Raw (Join-Path (Split-Path $PSScriptRoot -Parent) 'WinSecCheck.ps1')
        $script:ServicosQueNuncaMudam = @('WinDefend', 'WdNisSvc', 'SecurityHealthService', 'Sense', 'wuauserv', 'UsoSvc',
            'WaaSMedicSvc', 'BITS', 'mpssvc', 'BFE', 'EventLog', 'CryptSvc', 'wscsvc', 'Dnscache', 'WSearch',
            'tacticalrmm', 'Mesh Agent', 'WazuhSvc', 'glpi-agent', 'AnyDesk', 'DoSvc')
    }

    It 'politica <Nome> = <Valor> faz parte dos ajustes de segundo plano' -TestCases @(
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Nome = 'AllowTelemetry'; Valor = 1 },
        @{ Caminho = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'; Nome = 'DODownloadMode'; Valor = 0 }
    ) {
        param($Caminho, $Nome, $Valor)
        $p = $PoliticasMemoria | Where-Object { $_.Nome -eq $Nome }
        $p | Should -Not -BeNullOrEmpty
        $p.Caminho | Should -Be $Caminho
        $p.Valor | Should -Be $Valor
    }

    It 'Delivery Optimization nunca usa o modo 100 (a Microsoft proibe: falhas de download)' {
        $Texto | Should -Not -Match 'DODownloadMode[^\r\n]*Valor\s*=\s*100'
    }

    It 'o app Copilot entra na lista de remocao e nao esta protegido' {
        $BloatwareAppx | Should -Contain 'Microsoft.Copilot'
        ($AppxProtegidos | Where-Object { 'Microsoft.Copilot' -like $_ }) | Should -BeNullOrEmpty
    }

    It 'nenhum servico de fundo esta entre os que nunca mudam' {
        $conflito = @($ServicosFundo | Where-Object { $ServicosQueNuncaMudam -contains $_.Nome })
        ($conflito | ForEach-Object Nome) -join ', ' | Should -BeNullOrEmpty
    }

    It 'a tarefa Compatibility Appraiser fica de fora (Windows Update usa os dados dela)' {
        ($TarefasFundo | Where-Object { $_.Nome -like '*Appraiser*' }) | Should -BeNullOrEmpty
    }

    It 'so Set-ServicosFundo desativa servico, e so os da lista' {
        $erros = $null; $tokens = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Texto, [ref]$tokens, [ref]$erros)
        $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Set-ServicosFundo' }, $true)
        $f | Should -Not -BeNullOrEmpty
        $resto = $Texto.Replace($f.Extent.Text, '')
        $resto | Should -Not -Match '(?i)start=\s*disabled'
        $resto | Should -Not -Match '(?i)StartupType\s+Disabled'
    }

    It 'SysMain so entra com disco mecanico; DiagTrack sempre' {
        @(Get-ServicosFundoAlvo 'SSD') | Should -Not -Contain 'SysMain'
        @(Get-ServicosFundoAlvo 'SSD') | Should -Contain 'DiagTrack'
        @(Get-ServicosFundoAlvo 'HDD') | Should -Contain 'SysMain'
    }

    Context 'Aplicar e desfazer de verdade no Windows do CI' {
        BeforeAll {
            $script:Svc = 'WSCTesteSvc'
            if (-not (Get-Service $Svc -ErrorAction SilentlyContinue)) {
                New-Service -Name $Svc -BinaryPathName "$env:SystemRoot\System32\notepad.exe" -StartupType Manual | Out-Null
            }
            $script:Svc2 = 'WSCTesteSvcDesligado'
            if (-not (Get-Service $Svc2 -ErrorAction SilentlyContinue)) {
                New-Service -Name $Svc2 -BinaryPathName "$env:SystemRoot\System32\notepad.exe" -StartupType Disabled | Out-Null
            }
            $acao = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument '/c exit 0'
            Register-ScheduledTask -TaskPath '\WinSecCheckTeste\' -TaskName 'TarefaFundo' -Action $acao -Force | Out-Null
        }
        AfterAll {
            & sc.exe delete $Svc | Out-Null
            & sc.exe delete $Svc2 | Out-Null
            Unregister-ScheduledTask -TaskPath '\WinSecCheckTeste\' -TaskName 'TarefaFundo' -Confirm:$false -ErrorAction SilentlyContinue
        }
        BeforeEach {
            $script:Desfazer.Clear()
            Get-ChildItem $Saida -Filter 'desf*_*.json' -ErrorAction SilentlyContinue | Remove-Item -Force
        }

        It 'desativa servico e tarefa, ignora o que nao existe, e o Desfazer volta exatamente como estava' {
            $ServicosFundo = @(@{ Nome = $Svc }, @{ Nome = $Svc2 }, @{ Nome = 'ServicoQueNaoExiste' })
            $TarefasFundo = @(@{ Caminho = '\WinSecCheckTeste\'; Nome = 'TarefaFundo' }, @{ Caminho = '\WinSecCheckTeste\'; Nome = 'NaoExiste' })
            Mock Get-TipoMidia { 'SSD' }
            { Set-ServicosFundo } | Should -Not -Throw
            (Get-CimInstance Win32_Service -Filter "Name='$Svc'").StartMode | Should -Be 'Disabled'
            (Get-ScheduledTask -TaskPath '\WinSecCheckTeste\' -TaskName 'TarefaFundo').State | Should -Be 'Disabled'
            # o que ja estava desligado nao e registrado (o Desfazer nao pode liga-lo)
            @($script:Desfazer | Where-Object { $_.Nome -eq $Svc2 }).Count | Should -Be 0
            Save-Desfazer
            $script:Desfazer.Clear()
            $Forcar = $true
            Undo-Otimizacoes 6>$null
            (Get-CimInstance Win32_Service -Filter "Name='$Svc'").StartMode | Should -Be 'Manual'
            (Get-CimInstance Win32_Service -Filter "Name='$Svc2'").StartMode | Should -Be 'Disabled'
            (Get-ScheduledTask -TaskPath '\WinSecCheckTeste\' -TaskName 'TarefaFundo').State | Should -Not -Be 'Disabled'
        }

        It 'o Desfazer recusa servico fora da lista (registro adulterado nao liga nada)' {
            $ServicosFundo = @(@{ Nome = $Svc })
            & sc.exe config $Svc2 start= disabled | Out-Null
            $item = [pscustomobject]@{ Tipo = 'Servico'; Nome = $Svc2; Valor = 'auto'; Rodando = $false }
            ConvertTo-Json -InputObject @($item) | Set-Content (Join-Path $Saida 'desfazer_20260101_000003.json') -Encoding UTF8
            $Forcar = $true
            $saida = (Undo-Otimizacoes 6>&1 | Out-String)
            $saida | Should -Match 'FALHA'
            (Get-CimInstance Win32_Service -Filter "Name='$Svc2'").StartMode | Should -Be 'Disabled'
        }

        It 'a auditoria aponta o ajuste pendente com a correcao ServicosFundo' {
            $ServicosFundo = @(@{ Nome = $Svc })
            $TarefasFundo = @()
            Mock Get-TipoMidia { 'SSD' }
            $antes = $script:Resultados.Count
            Add-ResultadoServicosFundo 6>$null
            $r = $script:Resultados | Select-Object -Skip $antes | Where-Object Correcao -eq 'ServicosFundo'
            $r | Should -Not -BeNullOrEmpty
            $r.Detalhe | Should -Match $Svc
            while ($script:Resultados.Count -gt $antes) { $script:Resultados.RemoveAt($antes) }
            $IdsDesempenho | Should -Contain 'ServicosFundo'
        }
    }
}

Describe 'Modo Otimizar' {
    BeforeAll {
        $script:Arq = Join-Path $Saida 'medicao-repouso.json'
    }
    BeforeEach {
        Remove-Item $Arq -Force -ErrorAction SilentlyContinue
        $script:Ordem = New-Object System.Collections.Generic.List[string]
        Mock Invoke-Auditoria {
            $script:Ordem.Add("Auditoria:$([int]$script:SegundosMedicaoForcado)")
            $script:Medicao = [pscustomobject]@{ CPU = 30; RAM = 85 }
        }
        Mock Get-Nota { 50 }
        Mock New-PontoRestauracao { $script:Ordem.Add('Ponto') }
        Mock Invoke-Correcoes { $script:Ordem.Add("Correcoes:$Escopo") }
        Mock Remove-Bloatware { $script:Ordem.Add('Apps') }
        Mock Clear-ArquivosTemporarios { $script:Ordem.Add('Temporarios') }
        Mock Export-Relatorio { 0 }
    }

    It 'o parametro -Modo aceita Otimizar' {
        $cmd = Get-Command (Join-Path (Split-Path $PSScriptRoot -Parent) 'WinSecCheck.ps1')
        $cmd.Parameters['Modo'].Attributes.Where({ $_ -is [System.Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Contain 'Otimizar'
    }

    It 'sem confirmacao (SYSTEM sem -Forcar) so mede: nada e alterado e a medicao nao e gravada' {
        Mock Confirmar { $false }
        Invoke-Otimizar 6>$null | Out-Null
        ($script:Ordem -join ' > ') | Should -Be 'Auditoria:0'
        Test-Path $Arq | Should -BeFalse
    }

    It 'confirmado: mede, grava o antes, ponto de restauracao, ajustes, apps, temporarios e reavalia rapido' {
        Mock Confirmar { $true }
        $script:LimpezaFeita = $false
        Invoke-Otimizar 6>$null | Out-Null
        ($script:Ordem -join ' > ') | Should -Be 'Auditoria:0 > Ponto > Correcoes:Desempenho > Apps > Temporarios > Auditoria:10'
        (Get-Content -Raw $Arq | ConvertFrom-Json).CPU | Should -Be 30
        $script:SegundosMedicaoForcado | Should -BeNullOrEmpty
    }

    It 'rodar de novo nao apaga a medicao de antes da primeira otimizacao' {
        Mock Confirmar { $true }
        Save-MedicaoRepouso ([pscustomobject]@{ CPU = 77; RAM = 90 })
        Invoke-Otimizar 6>$null | Out-Null
        (Get-Content -Raw $Arq | ConvertFrom-Json).CPU | Should -Be 77
    }

    It 'o Desfazer apaga a medicao de antes (a proxima otimizacao mede de novo)' {
        Save-MedicaoRepouso ([pscustomobject]@{ CPU = 77; RAM = 90 })
        Get-ChildItem $Saida -Filter 'desfazer_*.json' -ErrorAction SilentlyContinue | Remove-Item -Force
        $Forcar = $true
        Undo-Otimizacoes 6>$null
        Test-Path $Arq | Should -BeFalse
    }
}
