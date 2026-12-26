#Requires -Modules Pester
# Regras de seguranca e funcoes do WinSecCheck.ps1 (carregado sem executar o bloco principal).

BeforeAll {
    $script:Raiz = Split-Path $PSScriptRoot -Parent
    $script:Alvo = Join-Path $script:Raiz 'WinSecCheck.ps1'
    $script:Saida = Join-Path $TestDrive 'saida'
    $env:WINSECCHECK_TESTE = '1'
    . $script:Alvo -PastaSaida $script:Saida
    $env:WINSECCHECK_TESTE = $null
    $script:Texto = Get-Content -Raw -Path $script:Alvo

    function Test-Casa([string]$Nome, [string[]]$Padroes) {
        [bool]($Padroes | Where-Object { $Nome -like $_ })
    }
}

Describe 'Listas protegidas' {
    It 'inicializacao essencial protege <Nome>' -TestCases @(
        @{ Nome = 'wazuh-agent' }, @{ Nome = 'TacticalRMM' }, @{ Nome = 'MeshAgent' },
        @{ Nome = 'SecurityHealth' }, @{ Nome = 'OneDrive' }
    ) {
        param($Nome)
        Test-Casa $Nome $InicializacaoEssencial | Should -BeTrue
    }

    It 'apps protegidos incluem <Nome>' -TestCases @(
        @{ Nome = 'Microsoft.WindowsStore' }, @{ Nome = 'Microsoft.DesktopAppInstaller' },
        @{ Nome = 'Microsoft.SecHealthUI' }, @{ Nome = 'MSTeams' }, @{ Nome = 'Microsoft.OutlookForWindows' }
    ) {
        param($Nome)
        Test-Casa $Nome $AppxProtegidos | Should -BeTrue
    }

    It 'nenhum app da lista de remocao esta protegido' {
        $conflitos = @($BloatwareAppx | Where-Object { $_ -notmatch '\*' -and (Test-Casa $_ $AppxProtegidos) })
        $conflitos -join ', ' | Should -BeNullOrEmpty
    }

    It 'o script nunca desliga <Descricao>' -TestCases @(
        @{ Descricao = 'protecao em tempo real do Defender'; Padrao = 'DisableRealtimeMonitoring\s+\$true' },
        @{ Descricao = 'o servico do Windows Update'; Padrao = 'wuauserv[^\r\n]*StartupType\s+Disabled' },
        @{ Descricao = 'o firewall'; Padrao = 'Set-NetFirewallProfile[^\r\n]*-Enabled\s+(False|\$false)' }
    ) {
        param($Descricao, $Padrao)
        $Texto | Should -Not -Match $Padrao
    }

    It 'fora das funcoes que devolvem o estado salvo, perfil do firewall so recebe -Enabled True' {
        # Undo-FirewallEstado e Register-VoltaFirewall so repoem o estado gravado ANTES da ativacao do WinSecCheck
        $erros = $null; $tokens = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Alvo, [ref]$tokens, [ref]$erros)
        $permitidas = @('Undo-FirewallEstado', 'Register-VoltaFirewall')
        $semPermitidas = $Texto
        foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $permitidas -contains $n.Name }, $true)) {
            $semPermitidas = $semPermitidas.Replace($f.Extent.Text, '')
        }
        $semPermitidas | Should -Not -Match 'Set-NetFirewallProfile[^\r\n]*-Enabled\s+(?!True\b)'
    }

    It 'a volta automatica so usa o estado salvo, sem valor fixo de desligar' {
        $erros = $null; $tokens = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Alvo, [ref]$tokens, [ref]$erros)
        foreach ($nome in 'Undo-FirewallEstado', 'Register-VoltaFirewall') {
            $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $nome }, $true)
            $f | Should -Not -BeNullOrEmpty
            $f.Extent.Text | Should -Not -Match '(?i)-Enabled\s+(False|\$false|0)\b'
        }
    }
}

Describe 'Execucao sem usuario (SYSTEM)' {
    It 'Confirmar sem -Forcar responde nao e nao pergunta' {
        Mock Read-Host { throw 'Read-Host nao deveria ser chamado' }
        $script:ComoSystem = $true
        $Forcar = $false
        try { Confirmar 'Teste?' | Should -BeFalse }
        finally { $script:ComoSystem = $false }
        Should -Invoke Read-Host -Times 0
    }

    It 'efeitos visuais sem usuario logado nao alteram nada nem falham' {
        Mock Get-PerfisCarregados { @() }
        Mock Set-RegValorComBackup { }
        $script:ComoSystem = $true
        try { { Set-EfeitosVisuaisDesempenho } | Should -Not -Throw }
        finally { $script:ComoSystem = $false }
        Should -Invoke Set-RegValorComBackup -Times 0
    }

    It 'lista perfis carregados em HKEY_USERS' {
        $perfis = @(Get-PerfisCarregados)
        $perfis.Count | Should -BeGreaterThan 0
        $perfis[0].Raiz | Should -Match '^HKU:\\S-1-5-21-'
    }
}

Describe 'Consulta de eventos' {
    It 'log de diagnostico desativado devolve lista vazia em vez de interromper a auditoria' {
        $filtro = @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 101, 102, 103; StartTime = (Get-Date).AddDays(-30) }
        { $script:r = @(Get-EventosSeguro $filtro) } | Should -Not -Throw
        $script:r.GetType().IsArray | Should -BeTrue
    }

    It 'o script nao chama Get-WinEvent fora de Get-EventosSeguro' {
        $chamadas = @([regex]::Matches($Texto, 'Get-WinEvent -FilterHashtable')).Count
        $chamadas | Should -Be 2   # uma em Get-EventosSeguro e a do tempo de boot, ja dentro de try/catch
    }
}

Describe 'Desfazer' {
    BeforeEach {
        $script:Chave = 'HKCU:\Software\LionsTesteWSC'
        Remove-Item $script:Chave -Recurse -Force -ErrorAction SilentlyContinue
        New-Item $script:Chave -Force | Out-Null
        New-ItemProperty $script:Chave -Name 'Existente' -Value 3 -PropertyType DWord -Force | Out-Null
        $script:Desfazer.Clear()
        Get-ChildItem $Saida -Filter 'desfazer_*.json' -ErrorAction SilentlyContinue | Remove-Item -Force
    }
    AfterEach { Remove-Item $script:Chave -Recurse -Force -ErrorAction SilentlyContinue }

    It 'restaura valor alterado e remove valor criado' {
        $Forcar = $true
        Set-RegValorComBackup $script:Chave 'Existente' 7
        Set-RegValorComBackup $script:Chave 'Novo' 1
        (Get-ItemProperty $script:Chave).Existente | Should -Be 7
        Save-Desfazer
        Undo-Otimizacoes
        (Get-ItemProperty $script:Chave).Existente | Should -Be 3
        (Get-Item $script:Chave).GetValueNames() | Should -Not -Contain 'Novo'
    }
}

Describe 'Integracao: auditoria somente leitura' {
    It 'termina com codigo 0 e gera relatorio HTML e CSV' {
        $pasta = Join-Path $TestDrive 'auditoria'
        $log = Join-Path $TestDrive 'auditoria.out'
        $p = Start-Process powershell.exe -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$log.err" -ArgumentList @(
            '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', $Alvo, '-Modo', 'Auditoria', '-Rapido', '-PastaSaida', $pasta)
        $null = $p.Handle   # sem isto o ExitCode pode vir vazio
        if (-not $p.WaitForExit(900000)) { $p.Kill(); throw 'auditoria passou de 15 minutos' }
        $saida = ((Get-Content $log, "$log.err" -ErrorAction SilentlyContinue) | Select-Object -Last 25) -join ' | '
        $p.ExitCode | Should -Be 0 -Because $saida
        @(Get-ChildItem $pasta -Filter 'relatorio_*.html').Count | Should -Be 1
        @(Get-ChildItem $pasta -Filter 'relatorio_*.csv').Count | Should -Be 1
    }
}

Describe 'Pasta de saida protegida' {
    It 'so Administradores e SYSTEM tem acesso, sem heranca, dono Administradores' {
        $acl = Get-Acl -LiteralPath $Saida
        $acl.AreAccessRulesProtected | Should -BeTrue
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        $sids = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
        ($sids -join ',') | Should -Be 'S-1-5-18,S-1-5-32-544'
    }

    It 'remove arquivo de desfazer criado por outro usuario' {
        $plantado = Join-Path $Saida 'desfazer_plantado.json'
        $legitimo = Join-Path $Saida 'desfazer_legitimo.json'
        Set-Content $plantado '[]'; Set-Content $legitimo '[]'
        Mock Get-DonoSid { 'S-1-5-32-545' } -ParameterFilter { $Caminho -like '*plantado*' }
        Protect-Pasta $Saida @('desfazer_*.json')
        Test-Path $plantado | Should -BeFalse
        Test-Path $legitimo | Should -BeTrue
    }

    It 'arquivo de desfazer gravado fica com dono Administradores' {
        $script:Desfazer.Clear()
        $script:Desfazer.Add([pscustomobject]@{ Tipo = 'Registro'; Caminho = 'HKCU:\Software\X'; Nome = 'Y'; Existia = $false; Valor = $null; TipoValor = 'DWord' })
        Save-Desfazer
        $arq = Get-ChildItem $Saida -Filter 'desfazer_2*.json' | Select-Object -First 1
        (Get-Acl -LiteralPath $arq.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        $script:Desfazer.Clear()
    }
}

Describe 'Initialize-PastaSaida' {
    It 'protege pasta nova' {
        $p = Join-Path $TestDrive ('nova' + [guid]::NewGuid().ToString('N'))
        Initialize-PastaSaida $p
        (Get-Acl -LiteralPath $p).AreAccessRulesProtected | Should -BeTrue
    }
    It 'nao altera permissoes de pasta existente fora de ProgramData\WinSecCheck' {
        $p = Join-Path $TestDrive ('existente' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $p | Out-Null
        Initialize-PastaSaida $p
        (Get-Acl -LiteralPath $p).AreAccessRulesProtected | Should -BeFalse
    }
    It 'protege pasta existente dentro de ProgramData\WinSecCheck' {
        $p = Join-Path $env:ProgramData ('WinSecCheck\teste' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $p -Force | Out-Null
        try {
            Initialize-PastaSaida $p
            (Get-Acl -LiteralPath $p).AreAccessRulesProtected | Should -BeTrue
        } finally { Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Ajustes 2.0.1' {
    It 'limite de temperatura: <Tipo>/<Barramento> = <Limite> C' -TestCases @(
        @{ Tipo = 'SSD'; Barramento = 'NVMe'; Limite = 70 },
        @{ Tipo = 'SSD'; Barramento = 'SATA'; Limite = 70 },
        @{ Tipo = 'Unspecified'; Barramento = 'NVMe'; Limite = 70 },
        @{ Tipo = 'HDD'; Barramento = 'SATA'; Limite = 55 },
        @{ Tipo = 'Unspecified'; Barramento = 'SATA'; Limite = 55 }
    ) {
        param($Tipo, $Barramento, $Limite)
        Get-LimiteTemperatura $Tipo $Barramento | Should -Be $Limite
    }

    It 'o proprio processo e o processo que o chamou ficam fora da medicao' {
        $ids = @(Get-IdsProprios)
        $ids | Should -Contain $PID
        $pai = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
        $ids | Should -Contain ([int]$pai)
        $m = Get-MedicaoDesempenho -Segundos 1
        $nome = (Get-Process -Id $PID).ProcessName
        $esperado = @(Get-Process -Name $nome | Where-Object { $_.Id -notin $ids }).Count
        $linha = @($m.Processos | Where-Object { $_.Processo -eq $nome })
        $real = if ($linha) { $linha[0].Instancias } else { 0 }
        $real | Should -Be $esperado
    }
}

Describe 'Ajustes 2.1.1' {
    Context 'Desfazer com execucoes repetidas' {
        BeforeEach {
            $script:Chave = 'HKCU:\Software\LionsTesteWSC211'
            Remove-Item $script:Chave -Recurse -Force -ErrorAction SilentlyContinue
            New-Item $script:Chave -Force | Out-Null
            New-ItemProperty $script:Chave -Name 'Existente' -Value 3 -PropertyType DWord -Force | Out-Null
            $script:Desfazer.Clear()
            Get-ChildItem $Saida -Filter 'desf*_*.json' -ErrorAction SilentlyContinue | Remove-Item -Force
        }
        AfterEach { Remove-Item $script:Chave -Recurse -Force -ErrorAction SilentlyContinue }

        It 'duas otimizacoes seguidas: Desfazer volta ao valor ORIGINAL e desfaz os dois registros' {
            $Forcar = $true
            # Cada execucao real tem seu proprio carimbo; aqui o nome de cada registro e fixado depois de salvo
            function Save-Como([string]$Nome) {
                Save-Desfazer
                Get-ChildItem $Saida -Filter 'desfazer_*.json' | Where-Object { $_.Name -notmatch '^desfazer_20260101_' } |
                    Rename-Item -NewName $Nome
                $script:Desfazer.Clear()
            }
            Set-RegValorComBackup $script:Chave 'Existente' 7
            Set-RegValorComBackup $script:Chave 'Novo' 1
            Save-Como 'desfazer_20260101_000001.json'
            # segunda execucao (ex.: o Tactical repetiu o comando): o "original" gravado ja e o otimizado
            Set-RegValorComBackup $script:Chave 'Existente' 7
            Set-RegValorComBackup $script:Chave 'Novo' 1
            Save-Como 'desfazer_20260101_000002.json'
            @(Get-ChildItem $Saida -Filter 'desfazer_*.json').Count | Should -Be 2

            Undo-Otimizacoes

            (Get-ItemProperty $script:Chave).Existente | Should -Be 3
            (Get-Item $script:Chave).GetValueNames() | Should -Not -Contain 'Novo'
            @(Get-ChildItem $Saida -Filter 'desfazer_*.json').Count | Should -Be 0
            @(Get-ChildItem $Saida -Filter 'desfeito_*.json').Count | Should -Be 2
        }
    }

    Context 'Texto no console sem depender da codificacao do Tactical' {
        It 'acentos vindos do Windows saem sem acento no console e ficam intactos no relatorio' {
            $antes = $script:Resultados.Count
            $nome = 'Servi' + [char]0x00E7 + 'o de Seguran' + [char]0x00E7 + 'a ' + [char]0x00C1 + 'gil'
            $saida = (Add-Resultado 'Teste' 'Item' 'Info' $nome 6>&1 | Out-String)
            $saida | Should -Match 'Servico de Seguranca Agil'
            ($saida -replace '[\x00-\x7F]', '') | Should -BeNullOrEmpty
            $script:Resultados[$antes].Detalhe | Should -Be $nome
            $script:Resultados.RemoveAt($antes)
        }
    }

    Context 'Mensagem sobre aplicativos indesejados' {
        It 'diz o comando certo e avisa que a remocao nao tem Desfazer' {
            Mock Get-BloatwareInstalado { [pscustomobject]@{ Name = 'Microsoft.XboxGamingOverlay' } }
            Mock Get-Win32Suspeitos { }
            $antes = $script:Resultados.Count
            Test-Software 6>$null
            $r = $script:Resultados | Select-Object -Skip $antes | Where-Object Item -eq 'Bloatware (Store)'
            $r.Detalhe | Should -Match '-Modo Corrigir -RemoverBloatware -Forcar'
            $r.Detalhe | Should -Match 'sem Desfazer'
            while ($script:Resultados.Count -gt $antes) { $script:Resultados.RemoveAt($antes) }
        }
    }
}
