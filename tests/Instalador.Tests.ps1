#Requires -Modules Pester
# install.ps1: baixa de releases e confere a assinatura da Lions em vez de hashes fixos.

BeforeAll {
    $script:Alvo = Join-Path (Split-Path $PSScriptRoot -Parent) 'install.ps1'
    $script:Texto = Get-Content -Raw $script:Alvo
    # Carrega as funcoes do instalador sem executa-lo (ele roda inteiro dentro de & { ... })
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Alvo, [ref]$null, [ref]$null)
    $funcoes = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    foreach ($f in $funcoes) { . ([scriptblock]::Create($f.Extent.Text)) }
    $SidAdministradores = 'S-1-5-32-544'; $SidSystem = 'S-1-5-18'

    $script:CertA = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Lions Teste Inst A' -CertStoreLocation Cert:\CurrentUser\My
    $script:CertB = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Lions Teste Inst B' -CertStoreLocation Cert:\CurrentUser\My
    function New-ScriptTeste([string]$Caminho, $Certificado) {
        Set-Content -Path $Caminho -Value 'exit 0' -Encoding Ascii
        if ($Certificado) { [void](Set-AuthenticodeSignature -FilePath $Caminho -Certificate $Certificado -HashAlgorithm SHA256) }
        $Caminho
    }
}

AfterAll {
    foreach ($c in @($script:CertA, $script:CertB)) { if ($c) { Remove-Item "Cert:\CurrentUser\My\$($c.Thumbprint)" -Force -ErrorAction SilentlyContinue } }
}

Describe 'install.ps1' {
    It 'nao usa codigo-fonte nem hashes fixos' {
        $Texto | Should -Not -Match 'raw\.githubusercontent\.com'
        $Texto | Should -Not -Match '\$HashEsperado'
    }
    It 'baixa da ultima release estavel' {
        $Texto | Should -Match 'releases/latest/download'
    }
    It 'protege a pasta de trabalho' {
        $Texto | Should -Match 'Protect-Pasta'
    }
    It 'aceita assinado pela Lions' {
        Test-AssinaturaLions (New-ScriptTeste (Join-Path $TestDrive 'a.ps1') $CertA) $CertA.Thumbprint | Should -BeNullOrEmpty
    }
    It 'recusa sem assinatura' {
        Test-AssinaturaLions (New-ScriptTeste (Join-Path $TestDrive 's.ps1') $null) $CertA.Thumbprint | Should -Match 'sem assinatura'
    }
    It 'recusa alterado depois de assinado' {
        $f = New-ScriptTeste (Join-Path $TestDrive 'x.ps1') $CertA
        Set-Content -Path $f -Value ((Get-Content -Raw $f) -replace 'exit 0', 'exit 9') -Encoding Ascii -NoNewline
        Test-AssinaturaLions $f $CertA.Thumbprint | Should -Match 'HashMismatch'
    }
    It 'recusa assinado por outro certificado' {
        Test-AssinaturaLions (New-ScriptTeste (Join-Path $TestDrive 'b.ps1') $CertB) $CertA.Thumbprint | Should -Match 'outro certificado'
    }
    It 'a regra de assinatura e identica a do carregador' {
        function Get-CorpoFuncao([string]$Arquivo, [string]$Nome) {
            $a = [System.Management.Automation.Language.Parser]::ParseFile($Arquivo, [ref]$null, [ref]$null)
            $f = $a.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $Nome }, $true)
            ($f.Body.Extent.Text -replace '\s+', ' ').Trim()
        }
        $carregador = Join-Path (Split-Path $PSScriptRoot -Parent) 'tactical\WinSecCheck-Tactical.ps1'
        foreach ($nome in 'Test-AssinaturaLions', 'Test-Sintaxe', 'Protect-Pasta', 'Get-DonoSid') {
            Get-CorpoFuncao $Alvo $nome | Should -Be (Get-CorpoFuncao $carregador $nome) -Because $nome
        }
    }
}
