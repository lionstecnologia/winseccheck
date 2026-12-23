#Requires -Modules Pester
# Certificado da Lions, assinatura dos scripts e workflows de publicacao.

BeforeAll {
    $script:Raiz = Split-Path $PSScriptRoot -Parent
    $env:WINSECCHECK_TESTE = '1'
    . (Join-Path $script:Raiz 'tactical\WinSecCheck-Tactical.ps1')
    $env:WINSECCHECK_TESTE = $null
    $script:Senha = ConvertTo-SecureString 'Senha-de-teste-123!' -AsPlainText -Force
    $script:ScriptsPublicados = @('WinSecCheck.ps1', 'WinSecServer.ps1', 'install.ps1', 'tactical\WinSecCheck-Tactical.ps1')
}

Describe 'Novo-CertificadoLions.ps1' {
    BeforeAll {
        $script:SaidaCert = Join-Path $TestDrive 'cert'
        $script:Resultado = & (Join-Path $Raiz 'scripts\Novo-CertificadoLions.ps1') -Saida $script:SaidaCert -Senha $Senha
    }
    It 'gera PFX, CER e o Base64 do PFX em arquivo' {
        Test-Path (Join-Path $SaidaCert 'lions-assinatura.pfx') | Should -BeTrue
        Test-Path (Join-Path $SaidaCert 'lions-assinatura.cer') | Should -BeTrue
        Test-Path (Join-Path $SaidaCert 'lions-assinatura-pfx-base64.txt') | Should -BeTrue
    }
    It 'certificado de assinatura de codigo, RSA 3072, validade de 3 anos' {
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2((Join-Path $SaidaCert 'lions-assinatura.cer'))
        $c.Subject | Should -Be 'CN=Lions Tecnologia - Assinatura de Codigo'
        ($c.EnhancedKeyUsageList.ObjectId) | Should -Contain '1.3.6.1.5.5.7.3.3'
        $c.PublicKey.Key.KeySize | Should -Be 3072
        ($c.NotAfter - $c.NotBefore).TotalDays | Should -BeGreaterThan 1090
        ($c.NotAfter - $c.NotBefore).TotalDays | Should -BeLessThan 1100
    }
    It 'devolve a impressao digital e nao deixa a chave no repositorio de certificados' {
        $Resultado.Impressao | Should -Match '^[0-9A-F]{40}$'
        Test-Path "Cert:\CurrentUser\My\$($Resultado.Impressao)" | Should -BeFalse
    }
    It 'nunca grava a senha em arquivo' {
        $textos = Get-ChildItem $SaidaCert -Filter '*.txt' | ForEach-Object { Get-Content -Raw $_.FullName }
        ($textos -join ' ') | Should -Not -Match 'Senha-de-teste-123'
    }
}

Describe 'Assinar-Scripts.ps1' {
    BeforeAll {
        $script:Dados = & (Join-Path $Raiz 'scripts\Novo-CertificadoLions.ps1') -Saida (Join-Path $TestDrive 'cert2') -Senha $Senha
        $script:Pfx = Join-Path $TestDrive 'cert2\lions-assinatura.pfx'
    }
    BeforeEach {
        $script:Dist = Join-Path $TestDrive ("dist" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Dist | Out-Null
        $script:Copias = foreach ($s in $ScriptsPublicados) { $d = Join-Path $script:Dist (Split-Path $s -Leaf); Copy-Item (Join-Path $Raiz $s) $d; $d }
    }
    It 'assina os scripts publicados e o carregador aceita todos' {
        & (Join-Path $Raiz 'scripts\Assinar-Scripts.ps1') -CaminhoPfx $Pfx -Senha $Senha -Arquivos $Copias -ImpressaoEsperada $Dados.Impressao -ServidorCarimbo ''
        foreach ($c in $Copias) { Test-AssinaturaLions $c $Dados.Impressao | Should -BeNullOrEmpty -Because $c }
    }
    It 'falha se o certificado nao for o esperado' {
        { & (Join-Path $Raiz 'scripts\Assinar-Scripts.ps1') -CaminhoPfx $Pfx -Senha $Senha -Arquivos $Copias -ImpressaoEsperada ('A' * 40) -ServidorCarimbo '' } | Should -Throw
    }
    It 'falha com a senha errada' {
        $errada = ConvertTo-SecureString 'errada' -AsPlainText -Force
        { & (Join-Path $Raiz 'scripts\Assinar-Scripts.ps1') -CaminhoPfx $Pfx -Senha $errada -Arquivos $Copias -ImpressaoEsperada $Dados.Impressao -ServidorCarimbo '' } | Should -Throw
    }
}

Describe 'Workflows' {
    BeforeAll {
        $script:Release = Get-Content -Raw (Join-Path $Raiz '.github\workflows\release.yml')
        $script:Ci = Get-Content -Raw (Join-Path $Raiz '.github\workflows\ci.yml')
    }
    It 'release so roda em tag de versao' { $Release | Should -Match "tags:\s*\[\s*'v\*\.\*\.\*'\s*\]" }
    It 'assinatura roda no ambiente protegido assinatura' { $Release | Should -Match 'environment:\s*assinatura' }
    It 'testes rodam antes de assinar' { $Release | Should -Match 'needs:\s*testes' }
    It 'apaga o PFX mesmo se algo falhar' { $Release | Should -Match '(?s)if:\s*always\(\).*?Remove-Item[^\n]*pfx' }
    It 'publica como pre-release (canal piloto)' { $Release | Should -Match '--prerelease' }
    It 'confere que a tag esta na main' { $Release | Should -Match 'merge-base --is-ancestor' }
    It 'usa a impressao digital gravada no carregador' { $Release | Should -Match 'ImpressaoDigitalLions' }
    It 'todas as actions fixadas por commit em <Nome>' -TestCases @(@{ Nome = 'ci' }, @{ Nome = 'release' }) {
        param($Nome)
        $t = if ($Nome -eq 'ci') { $Ci } else { $Release }
        $usos = [regex]::Matches($t, 'uses:\s*(\S+)') | ForEach-Object { $_.Groups[1].Value }
        @($usos | Where-Object { $_ -notmatch '@[0-9a-f]{40}$' }) -join ', ' | Should -BeNullOrEmpty
    }
}

Describe 'Impressao digital da Lions' {
    It 'configurada e igual no carregador e no instalador' {
        $padrao = "\`$ImpressaoDigitalLions = '([^']*)'"
        $car = [regex]::Match((Get-Content -Raw (Join-Path $Raiz 'tactical\WinSecCheck-Tactical.ps1')), $padrao).Groups[1].Value
        $ins = [regex]::Match((Get-Content -Raw (Join-Path $Raiz 'install.ps1')), $padrao).Groups[1].Value
        $car | Should -Match '^[0-9A-F]{40}$'
        $ins | Should -Be $car
    }
}
