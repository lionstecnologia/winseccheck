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
