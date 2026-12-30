#Requires -Modules Pester
# Contexto do projeto: CLAUDE.md, skills, fases e runbook do Tactical.

BeforeDiscovery {
    $raiz = Split-Path $PSScriptRoot -Parent
    $script:Skills = @(Get-ChildItem (Join-Path $raiz '.claude\skills') -Filter 'SKILL.md' -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object { @{ Nome = $_.Directory.Name; Caminho = $_.FullName } })
    $script:Fases = 0..6 | ForEach-Object { @{ Fase = "F$_" } }
}

BeforeAll { $script:Raiz = Split-Path $PSScriptRoot -Parent }

Describe 'Contexto do projeto' {
    It 'CLAUDE.md existe e cita as regras inegociaveis' {
        $t = Get-Content -Raw (Join-Path $Raiz 'CLAUDE.md')
        $t | Should -Match 'assinad'
        $t | Should -Match 'autoriza'
    }
    It 'existem as 4 skills do projeto' {
        $nomes = $Skills | ForEach-Object { $_.Nome } | Sort-Object
        ($nomes -join ',') | Should -Be 'winseccheck-diagnostico,winseccheck-execucao-de-fase,winseccheck-mudanca,winseccheck-publicacao'
    }
    It 'skill <Nome> tem name igual a pasta e description' -TestCases $Skills {
        param($Nome, $Caminho)
        $t = Get-Content -Raw $Caminho
        $t | Should -Match "(?m)^name:\s*`"?$Nome`"?\s*$"
        $t | Should -Match '(?m)^description:\s*\S'
    }
    It 'fase <Fase> documentada' -TestCases $Fases {
        param($Fase)
        @(Get-ChildItem (Join-Path $Raiz 'docs\projeto') -Filter "$Fase-*.md").Count | Should -Be 1
    }
    It 'runbook do Tactical cita <Arg>' -TestCases @(@{ Arg = '-Canal' }, @{ Arg = '-Versao' }, @{ Arg = '-PermitirSemAssinatura' }) {
        param($Arg)
        Get-Content -Raw (Join-Path $Raiz 'docs\tactical.md') | Should -Match ([regex]::Escape($Arg))
    }
    It 'runbook do Tactical explica o script unico: <Padrao>' -TestCases @(
        @{ Padrao = 'Default Args `-Modo Auditoria`' }, @{ Padrao = '`-Modo Otimizar` \(Enter\) e `-Forcar`' }, @{ Padrao = '`-Modo Desfazer` \(Enter\) e `-Forcar`' },
        @{ Padrao = 'Save results to Agent Notes' }, @{ Padrao = 'n.{1,3}o voltam com o Desfazer' }
    ) {
        param($Padrao)
        Get-Content -Raw (Join-Path $Raiz 'docs\tactical.md') | Should -Match $Padrao
    }

    It 'a regra 4 registra a unica excecao (apps no Otimizar)' {
        Get-Content -Raw (Join-Path $Raiz 'CLAUDE.md') | Should -Match 'Otimizar'
    }

    It 'runbook do Tactical explica o firewall: <Arg>' -TestCases @(
        @{ Arg = '-Modo Firewall' }, @{ Arg = 'FirewallAtivar' }, @{ Arg = 'FirewallConfirmar' },
        @{ Arg = 'WinSecCheck-VoltaFirewall' }, @{ Arg = '-MinutosVolta' }, @{ Arg = 'pfirewall.log' }
    ) {
        param($Arg)
        Get-Content -Raw (Join-Path $Raiz 'docs\tactical.md') | Should -Match ([regex]::Escape($Arg))
    }
}
