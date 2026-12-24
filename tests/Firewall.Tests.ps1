#Requires -Modules Pester
# Firewall nas estacoes: levantamento, proposta, ativacao com volta automatica e desfazer.

BeforeAll {
    $script:Raiz = Split-Path $PSScriptRoot -Parent
    $script:Alvo = Join-Path $script:Raiz 'WinSecCheck.ps1'
    $script:Saida = Join-Path $TestDrive 'saida'
    $env:WINSECCHECK_TESTE = '1'
    . $script:Alvo -PastaSaida $script:Saida
    $env:WINSECCHECK_TESTE = $null
}

Describe 'Corrigir nao liga o firewall sem liberacoes' {
    It 'a correcao Firewall nao chama Set-NetFirewallProfile e orienta o caminho seguro' {
        Mock Set-NetFirewallProfile { }
        $script:Acoes.Clear()
        Invoke-Correcao 'Firewall'
        Should -Invoke Set-NetFirewallProfile -Times 0
        ($script:Acoes | ForEach-Object { $_.Resultado }) -join ' ' | Should -Match 'FirewallAtivar'
    }
}

Describe 'Proposta de liberacoes' {
    BeforeAll {
        function New-PortaTeste([int]$Porta, [string[]]$Origens = @(), [bool]$Sistema = $false, [string]$Processo = 'app', [string]$Caminho = 'C:\App\app.exe') {
            [pscustomobject]@{ Porta = $Porta; Processo = $Processo; Caminho = $Caminho; Servicos = ''; Sistema = $Sistema; Origens = @($Origens); AmostrasComUso = @($Origens).Count; Primeira = ''; Ultima = '' }
        }
        function New-LevantamentoTeste($Portas = @(), [string[]]$Compartilhamentos = @(), [bool]$Impressora = $false, $Udp = @()) {
            [pscustomobject]@{
                Dias = @('2026-12-01', '2026-12-02', '2026-12-03', '2026-12-04', '2026-12-05')
                Redes = @('192.168.2.0/24'); Portas = @($Portas); UdpTerceiros = @($Udp)
                Compartilhamentos = @($Compartilhamentos); ImpressoraCompartilhada = $Impressora
            }
        }
    }

    It 'libera porta com conexao observada, para o programa e so a rede da empresa' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 9000 @('192.168.2.20')))
        $r = @($p.Regras | Where-Object { $_.Tipo -eq 'Porta' -and $_.Porta -eq 9000 })
        $r.Count | Should -Be 1
        $r[0].Programa | Should -Be 'C:\App\app.exe'
        ($r[0].Origens -join ',') | Should -Be '192.168.2.0/24'
        $r[0].Nome | Should -Be 'WinSecCheck - app - TCP 9000'
    }
    It 'libera banco de dados em escuta mesmo sem uso observado' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 5432 @() $false 'postgres'))
        @($p.Regras | Where-Object { $_.Porta -eq 5432 }).Count | Should -Be 1
    }
    It 'nao libera porta sem uso fora do catalogo' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 8080))
        @($p.Regras | Where-Object { $_.Porta -eq 8080 }).Count | Should -Be 0
        @($p.NaoLiberadas | Where-Object { $_.Porta -eq 8080 }).Count | Should -Be 1
    }
    It 'nunca inclui origem publica e avisa' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 9000 @('192.168.2.20', '8.8.8.8')))
        ($p.Regras | Where-Object { $_.Porta -eq 9000 }).Origens | Should -Not -Contain '8.8.8.8'
        ($p.Alertas -join ' ') | Should -Match '8\.8\.8\.8'
    }
    It 'inclui origem privada observada fora da rede da empresa' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 9000 @('10.5.0.9')))
        ($p.Regras | Where-Object { $_.Porta -eq 9000 }).Origens | Should -Contain '10.5.0.9'
    }
    It 'compartilhamentos administrativos nao liberam a porta 445' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 445 @() $false 'System' 'System') @('C$', 'ADMIN$', 'IPC$'))
        @($p.Regras | Where-Object { $_.Porta -eq 445 }).Count | Should -Be 0
    }
    It 'pasta compartilhada libera a 445 sem filtro de programa' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 445 @() $false 'System' 'System') @('C$', 'prodoctor'))
        $r = @($p.Regras | Where-Object { $_.Porta -eq 445 })
        $r.Count | Should -Be 1
        $r[0].Programa | Should -BeNullOrEmpty
    }
    It 'impressora compartilhada libera RPC so para o spooler' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @() @() $true)
        $rpc = @($p.Regras | Where-Object { $_.Tipo -in 'RPCEPMap', 'RPC' })
        $rpc.Count | Should -Be 2
        ($rpc | Where-Object { $_.Tipo -eq 'RPC' }).Programa | Should -Match 'spoolsv\.exe$'
    }
    It 'sempre libera ping da rede da empresa' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste)
        $ping = @($p.Regras | Where-Object { $_.Tipo -eq 'Ping' })
        $ping.Count | Should -Be 1
        ($ping[0].Origens -join ',') | Should -Be '192.168.2.0/24'
    }
    It 'ignora portas de sistema' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @(New-PortaTeste 49670 @('192.168.2.20') $true 'svchost'))
        @($p.Regras | Where-Object { $_.Porta -eq 49670 }).Count | Should -Be 0
        @($p.NaoLiberadas | Where-Object { $_.Porta -eq 49670 }).Count | Should -Be 0
    }
    It 'UDP de terceiros vira alerta para verificar' {
        $p = Get-PropostaFirewall (New-LevantamentoTeste @() @() $false @([pscustomobject]@{ Porta = 4000; Processo = 'equip' }))
        ($p.Alertas -join ' ') | Should -Match 'verificar'
    }
}

Describe 'Redes da empresa e arquivo do levantamento' {
    It 'ignora APIPA, loopback e IP publico' {
        Mock Get-NetIPAddress {
            @([pscustomobject]@{ IPAddress = '169.254.3.4'; PrefixLength = 16 },
              [pscustomobject]@{ IPAddress = '192.168.2.7'; PrefixLength = 24 },
              [pscustomobject]@{ IPAddress = '127.0.0.1'; PrefixLength = 8 },
              [pscustomobject]@{ IPAddress = '8.8.4.4'; PrefixLength = 24 })
        }
        (@(Get-RedesEmpresa) -join ',') | Should -Be '192.168.2.0/24'
    }
    It 'IP dentro e fora da rede' {
        Test-IpNaRede '192.168.2.200' '192.168.2.0/24' | Should -BeTrue
        Test-IpNaRede '192.168.3.1' '192.168.2.0/24' | Should -BeFalse
        Test-IpPrivado '172.20.1.1' | Should -BeTrue
        Test-IpPrivado '172.32.1.1' | Should -BeFalse
    }
    It 'arquivo corrompido: avisa, guarda copia e recomeca' {
        $f = Join-Path $TestDrive 'lev.json'
        Set-Content $f '{quebrado'
        { $script:l = Read-LevantamentoFirewall $f } | Should -Not -Throw
        @($script:l.Dias).Count | Should -Be 0
        Test-Path "$f.corrompido" | Should -BeTrue
    }
    It 'junta amostras de dias diferentes sem repetir origens' {
        $a1 = [pscustomobject]@{ Data = '2026-12-01'; Redes = @('192.168.2.0/24'); Escuta = @([pscustomobject]@{ Porta = 9000; Processo = 'app'; Caminho = 'C:\App\app.exe'; Servicos = ''; Sistema = $false }); Entradas = @([pscustomobject]@{ Porta = 9000; Origem = '192.168.2.20' }); UdpTerceiros = @(); Compartilhamentos = @(); ImpressoraCompartilhada = $false }
        $a2 = [pscustomobject]@{ Data = '2026-12-02'; Redes = @('192.168.2.0/24'); Escuta = $a1.Escuta; Entradas = @([pscustomobject]@{ Porta = 9000; Origem = '192.168.2.20' }, [pscustomobject]@{ Porta = 9000; Origem = '192.168.2.21' }); UdpTerceiros = @(); Compartilhamentos = @('prodoctor'); ImpressoraCompartilhada = $false }
        $l = Merge-LevantamentoFirewall (Read-LevantamentoFirewall (Join-Path $TestDrive 'nao-existe.json')) $a1
        $l = Merge-LevantamentoFirewall $l $a2
        @($l.Dias).Count | Should -Be 2
        $p9000 = @($l.Portas | Where-Object { $_.Porta -eq 9000 })
        $p9000.Count | Should -Be 1
        (@($p9000[0].Origens) | Sort-Object) -join ',' | Should -Be '192.168.2.20,192.168.2.21'
        @($l.Compartilhamentos) | Should -Contain 'prodoctor'
    }
    It 'gravado e lido de volta continua igual' {
        $f = Join-Path $Saida 'levantamento-firewall.json'
        $l = Merge-LevantamentoFirewall (Read-LevantamentoFirewall (Join-Path $TestDrive 'vazio.json')) ([pscustomobject]@{ Data = '2026-12-01'; Redes = @('10.0.0.0/24'); Escuta = @(); Entradas = @(); UdpTerceiros = @(); Compartilhamentos = @(); ImpressoraCompartilhada = $true })
        Save-LevantamentoFirewall $l $f
        $lido = Read-LevantamentoFirewall $f
        @($lido.Dias) -join ',' | Should -Be '2026-12-01'
        $lido.ImpressoraCompartilhada | Should -BeTrue
        (Get-Acl -LiteralPath $f).GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
    }
}

Describe 'Integracao: levantamento nao altera nada' {
    It 'Modo Firewall termina com 0, grava o levantamento e nao mexe em regras nem perfis' {
        $antesRegras = @(Get-NetFirewallRule).Count
        $antesPerfis = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ','
        $pasta = Join-Path $TestDrive 'lev'
        $log = Join-Path $TestDrive 'lev.out'
        $p = Start-Process powershell.exe -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$log.err" -ArgumentList @(
            '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Alvo, '-Modo', 'Firewall', '-AmostrasFirewall', '1', '-PastaSaida', $pasta)
        $null = $p.Handle
        if (-not $p.WaitForExit(300000)) { $p.Kill(); throw 'passou de 5 minutos' }
        $saida = ((Get-Content $log, "$log.err" -ErrorAction SilentlyContinue) | Select-Object -Last 20) -join ' | '
        $p.ExitCode | Should -Be 0 -Because $saida
        Test-Path (Join-Path $pasta 'levantamento-firewall.json') | Should -BeTrue
        @(Get-NetFirewallRule).Count | Should -Be $antesRegras
        ((Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ',') | Should -Be $antesPerfis
    }
}

Describe 'Ativacao: recusas' {
    BeforeAll {
        function New-LevValido([int]$Dias = 5) {
            [pscustomobject]@{
                Dias = @(1..$Dias | ForEach-Object { '2026-12-{0:00}' -f $_ }); Redes = @('192.168.50.0/24')
                Portas = @([pscustomobject]@{ Porta = 9000; Processo = 'app'; Caminho = 'C:\App\app.exe'; Servicos = ''; Sistema = $false; Origens = @('192.168.50.20'); AmostrasComUso = 3; Primeira = ''; Ultima = '' })
                UdpTerceiros = @(); Compartilhamentos = @(); ImpressoraCompartilhada = $false
            }
        }
    }
    BeforeEach {
        $script:TipoProduto = 1
        Mock Test-FirewallPorGpo { $false }
        Mock Get-FirewallTerceiro { '' }
        Mock Get-NetFirewallProfile { @('Domain', 'Private', 'Public') | ForEach-Object { [pscustomobject]@{ Name = $_; Enabled = 'False'; DefaultOutboundAction = 'Allow'; LogBlocked = 'False' } } }
        Remove-Item (Join-Path $Saida 'firewall-ativado.json') -Force -ErrorAction SilentlyContinue
    }

    It 'caso valido nao tem recusa' {
        $l = New-LevValido
        @(Get-MotivosRecusaFirewall $l (Get-PropostaFirewall $l)).Count | Should -Be 0
    }
    It 'recusa <Caso>' -TestCases @(
        @{ Caso = 'Windows Server'; Ajuste = { $script:TipoProduto = 3 }; Texto = 'Server' },
        @{ Caso = 'levantamento curto'; Ajuste = { $script:DiasTeste = 4 }; Texto = 'dia' },
        @{ Caso = 'GPO'; Ajuste = { Mock Test-FirewallPorGpo { $true } }; Texto = 'GPO' },
        @{ Caso = 'outro firewall'; Ajuste = { Mock Get-FirewallTerceiro { 'ESET Firewall' } }; Texto = 'ESET' },
        @{ Caso = 'saida bloqueada'; Ajuste = { Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultOutboundAction = 'Block'; LogBlocked = 'False' } } }; Texto = 'saida' },
        @{ Caso = 'ativacao anterior nao desfeita'; Ajuste = { Set-Content (Join-Path $Saida 'firewall-ativado.json') '{}' }; Texto = 'Desfazer' }
    ) {
        param($Caso, $Ajuste, $Texto)
        $script:DiasTeste = 5
        . $Ajuste
        $l = New-LevValido $script:DiasTeste
        $m = @(Get-MotivosRecusaFirewall $l (Get-PropostaFirewall $l))
        $m.Count | Should -BeGreaterThan 0
        ($m -join ' ') | Should -Match $Texto
    }
}

Describe 'Ativacao real no Windows (runner do CI)' {
    BeforeAll {
        $script:PerfisOriginais = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = "$($_.Enabled)"; LogBlocked = "$($_.LogBlocked)" } })
        function Reset-Teste {
            Get-NetFirewallRule -Group 'WinSecCheck' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall' -Confirm:$false -ErrorAction SilentlyContinue
            Remove-Item (Join-Path $Saida 'firewall-ativado.json') -Force -ErrorAction SilentlyContinue
            Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled False -LogBlocked False
        }
        function Save-LevTeste {
            $l = [pscustomobject]@{
                Dias = @('2026-12-01', '2026-12-02', '2026-12-03', '2026-12-04', '2026-12-05'); Redes = @('192.168.50.0/24')
                Portas = @([pscustomobject]@{ Porta = 9000; Processo = 'app'; Caminho = 'C:\App\app.exe'; Servicos = ''; Sistema = $false; Origens = @('192.168.50.20'); AmostrasComUso = 3; Primeira = ''; Ultima = '' })
                UdpTerceiros = @(); Compartilhamentos = @(); ImpressoraCompartilhada = $false
            }
            Save-LevantamentoFirewall $l (Join-Path $Saida 'levantamento-firewall.json')
        }
    }
    AfterAll {
        Get-NetFirewallRule -Group 'WinSecCheck' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall' -Confirm:$false -ErrorAction SilentlyContinue
        foreach ($p in $script:PerfisOriginais) { Set-NetFirewallProfile -Profile $p.Name -Enabled $p.Enabled -LogBlocked $p.LogBlocked }
    }
    BeforeEach {
        Reset-Teste
        Save-LevTeste
        $script:TipoProduto = 1
        $MinutosVolta = 120
        $Forcar = $true
        Mock Test-FirewallPorGpo { $false }
        Mock Get-FirewallTerceiro { '' }
    }

    It 'cria as liberacoes so para a rede da empresa, liga o firewall com log e agenda a volta' {
        Invoke-FirewallAtivar | Should -Be 0
        $regras = @(Get-NetFirewallRule -Group 'WinSecCheck')
        $regras.Count | Should -Be 2
        foreach ($r in $regras) {
            $end = @(($r | Get-NetFirewallAddressFilter).RemoteAddress)
            $end | Should -Not -Contain 'Any'
            ($end -join ',') | Should -Match '192\.168\.50\.0'
        }
        @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count | Should -Be 0
        @(Get-NetFirewallProfile | Where-Object { "$($_.LogBlocked)" -ne 'True' }).Count | Should -Be 0
        $t = Get-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall'
        $t.Settings.StartWhenAvailable | Should -BeTrue
        $minutos = ([datetime]$t.Triggers[0].StartBoundary - (Get-Date)).TotalMinutes
        $minutos | Should -BeGreaterThan 115
        $minutos | Should -BeLessThan 125
    }

    It 'segunda ativacao sem desfazer e recusada e nada muda' {
        Invoke-FirewallAtivar | Should -Be 0
        $antes = @(Get-NetFirewallRule -Group 'WinSecCheck').Count
        Invoke-FirewallAtivar | Should -Be 1
        @(Get-NetFirewallRule -Group 'WinSecCheck').Count | Should -Be $antes
    }

    It 'falha no meio: nenhuma regra sobra e o firewall continua desligado' {
        Mock New-NetFirewallRule { throw 'falha simulada' } -ParameterFilter { $DisplayName -eq 'WinSecCheck - Ping' }
        Invoke-FirewallAtivar | Should -Be 1
        @(Get-NetFirewallRule -Group 'WinSecCheck' -ErrorAction SilentlyContinue).Count | Should -Be 0
        @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq 'True' }).Count | Should -Be 0
        Get-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Test-Path (Join-Path $Saida 'firewall-ativado.json') | Should -BeFalse
    }

    It 'a volta automatica desliga o firewall e o Desfazer depois nao falha' {
        Invoke-FirewallAtivar | Should -Be 0
        Start-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall'
        $limite = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $limite -and @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq 'True' }).Count -gt 0) { Start-Sleep 3 }
        @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq 'True' }).Count | Should -Be 0
        $Forcar = $true
        { Undo-FirewallAtivacao } | Should -Not -Throw
        @(Get-NetFirewallRule -Group 'WinSecCheck' -ErrorAction SilentlyContinue).Count | Should -Be 0
        Get-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Test-Path (Join-Path $Saida 'firewall-ativado.json') | Should -BeFalse
    }

    It 'confirmar cancela a volta e mantem o firewall; desfazer volta ao estado anterior' {
        Invoke-FirewallAtivar | Should -Be 0
        Invoke-FirewallConfirmar | Should -Be 0
        Get-ScheduledTask -TaskName 'WinSecCheck-VoltaFirewall' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count | Should -Be 0
        $Forcar = $true
        Undo-FirewallAtivacao
        @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq 'True' }).Count | Should -Be 0
        @(Get-NetFirewallProfile | Where-Object { "$($_.LogBlocked)" -eq 'True' }).Count | Should -Be 0
        @(Get-NetFirewallRule -Group 'WinSecCheck' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }

    It 'nao toca em regras que nao sao do WinSecCheck' {
        New-NetFirewallRule -DisplayName 'Regra do cliente (teste)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9999 | Out-Null
        try {
            Invoke-FirewallAtivar | Should -Be 0
            $Forcar = $true
            Undo-FirewallAtivacao
            @(Get-NetFirewallRule -DisplayName 'Regra do cliente (teste)' -ErrorAction SilentlyContinue).Count | Should -Be 1
        } finally { Remove-NetFirewallRule -DisplayName 'Regra do cliente (teste)' -ErrorAction SilentlyContinue }
    }
}

Describe 'Modos do firewall (execucao do script)' {
    BeforeAll {
        $script:PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $script:Script = Join-Path (Split-Path $PSScriptRoot -Parent) 'WinSecCheck.ps1'
    }
    It 'o parametro -Modo aceita <M>' -TestCases @(@{ M = 'Firewall' }, @{ M = 'FirewallAtivar' }, @{ M = 'FirewallConfirmar' }) {
        param($M)
        $cmd = Get-Command $Script
        $cmd.Parameters['Modo'].Attributes.Where({ $_ -is [System.Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Contain $M
    }
    It 'parametros com limites seguros' {
        $p = (Get-Command $Script).Parameters
        $r = $p['MinutosVolta'].Attributes.Where({ $_ -is [System.Management.Automation.ValidateRangeAttribute] })[0]
        "$($r.MinRange)-$($r.MaxRange)" | Should -Be '30-480'
        $p.ContainsKey('AceitarLevantamentoCurto') | Should -BeTrue
    }
    It 'FirewallAtivar sem levantamento recusa (saida 1) e nao muda nada' {
        $pasta = Join-Path $TestDrive 'modo-ativar'
        $antes = @(Get-NetFirewallRule).Count
        $perfis = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '
        & $PsExe -NoProfile -ExecutionPolicy Bypass -File $Script -Modo FirewallAtivar -Forcar -PastaSaida $pasta | Out-Null
        $LASTEXITCODE | Should -Be 1
        @(Get-NetFirewallRule).Count | Should -Be $antes
        (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ' | Should -Be $perfis
    }
    It 'FirewallConfirmar sem ativacao termina com 1 sem mudar nada' {
        $pasta = Join-Path $TestDrive 'modo-confirmar'
        & $PsExe -NoProfile -ExecutionPolicy Bypass -File $Script -Modo FirewallConfirmar -Forcar -PastaSaida $pasta | Out-Null
        $LASTEXITCODE | Should -Be 1
    }
}
