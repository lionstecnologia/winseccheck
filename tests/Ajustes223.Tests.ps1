BeforeAll {
    $env:WINSECCHECK_TESTE = '1'
    $script:Saida = Join-Path $TestDrive 'saida'
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'WinSecCheck.ps1') -PastaSaida $script:Saida
}

Describe 'Ganho de espaco da limpeza' {
    It 'calcula ganhos acima de 2 GB (espaco livre e UInt64 no Windows)' {
        Get-GanhoMB ([uint64]100GB) ([uint64](100GB + 4673421312)) | Should -Be 4457
    }
    It 'nao fica negativo quando o espaco livre diminui (outro programa gravou)' {
        Get-GanhoMB ([uint64]100GB) ([uint64]99GB) | Should -Be 0
    }
}

Describe 'Otimizar termina mesmo se a limpeza falhar' {
    BeforeEach {
        $script:Ordem = New-Object System.Collections.Generic.List[string]
        Mock Invoke-Auditoria { $script:Ordem.Add("Auditoria:$([int]$script:SegundosMedicaoForcado)"); $script:Medicao = [pscustomobject]@{ CPU = 30; RAM = 85 } }
        Mock Get-Nota { 50 }
        Mock New-PontoRestauracao { }
        Mock Invoke-Correcoes { }
        Mock Remove-Bloatware { }
        Mock Clear-ArquivosTemporarios { throw 'falha simulada na limpeza' }
        Mock Export-Relatorio { 0 }
        Mock Confirmar { $true }
        $script:LimpezaFeita = $false
    }
    It 'avisa a falha da limpeza e ainda reavalia e gera o relatorio' {
        $saida = (Invoke-Otimizar 6>&1 | Out-String)
        ($script:Ordem -join ' > ') | Should -Be 'Auditoria:0 > Auditoria:10'
        $saida | Should -Match 'Limpeza'
        Should -Invoke Export-Relatorio -Times 1
    }
}
