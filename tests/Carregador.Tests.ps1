#Requires -Modules Pester
# Carregador do Tactical: canais, versao fixa, assinatura e copia local.

BeforeAll {
    $script:Raiz = Split-Path $PSScriptRoot -Parent
    $env:WINSECCHECK_TESTE = '1'
    . (Join-Path $script:Raiz 'tactical\WinSecCheck-Tactical.ps1')
    $env:WINSECCHECK_TESTE = $null

    $script:CertA = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Lions Teste A' -CertStoreLocation Cert:\CurrentUser\My
    $script:CertB = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Lions Teste B' -CertStoreLocation Cert:\CurrentUser\My

    function New-ScriptTeste([string]$Caminho, $Certificado, [string]$Conteudo = 'exit 0') {
        Set-Content -Path $Caminho -Value $Conteudo -Encoding Ascii
        if ($Certificado) { [void](Set-AuthenticodeSignature -FilePath $Caminho -Certificate $Certificado -HashAlgorithm SHA256) }
        return $Caminho
    }
}

AfterAll {
    foreach ($c in @($script:CertA, $script:CertB)) { if ($c) { Remove-Item "Cert:\CurrentUser\My\$($c.Thumbprint)" -Force -ErrorAction SilentlyContinue } }
}

Describe 'Test-AssinaturaLions' {
    It 'aceita arquivo assinado pelo certificado esperado' {
        $f = New-ScriptTeste (Join-Path $TestDrive 'a.ps1') $CertA
        Test-AssinaturaLions $f $CertA.Thumbprint | Should -BeNullOrEmpty
    }
    It 'recusa arquivo sem assinatura' {
        $f = New-ScriptTeste (Join-Path $TestDrive 'sem.ps1') $null
        Test-AssinaturaLions $f $CertA.Thumbprint | Should -Match 'sem assinatura|NotSigned'
    }
    It 'recusa arquivo alterado depois de assinado' {
        $f = New-ScriptTeste (Join-Path $TestDrive 'alterado.ps1') $CertA
        $t = Get-Content -Raw $f
        Set-Content -Path $f -Value ($t -replace 'exit 0', 'exit 9') -Encoding Ascii -NoNewline
        Test-AssinaturaLions $f $CertA.Thumbprint | Should -Match 'HashMismatch'
    }
    It 'recusa arquivo assinado por outro certificado' {
        $f = New-ScriptTeste (Join-Path $TestDrive 'b.ps1') $CertB
        Test-AssinaturaLions $f $CertA.Thumbprint | Should -Match 'outro certificado'
    }
    It 'recusa quando a impressao digital esperada esta vazia' {
        $f = New-ScriptTeste (Join-Path $TestDrive 'a2.ps1') $CertA
        Test-AssinaturaLions $f '' | Should -Match 'impressao digital'
    }
}

Describe 'Get-UrlArquivo' {
    It 'canal estavel usa a ultima release' {
        Get-UrlArquivo 'estavel' '' 'WinSecCheck.ps1' | Should -Be 'https://github.com/lionstecnologia/winseccheck/releases/latest/download/WinSecCheck.ps1'
    }
    It 'versao fixa usa a tag informada' {
        Get-UrlArquivo 'estavel' 'v2.0.0' 'WinSecCheck.ps1' | Should -Be 'https://github.com/lionstecnologia/winseccheck/releases/download/v2.0.0/WinSecCheck.ps1'
    }
    It 'canal piloto usa a release mais nova, inclusive pre-release' {
        Mock Invoke-RestMethod { @([pscustomobject]@{ tag_name = 'v2.1.0' }) }
        Get-UrlArquivo 'piloto' '' 'WinSecCheck.ps1' | Should -Be 'https://github.com/lionstecnologia/winseccheck/releases/download/v2.1.0/WinSecCheck.ps1'
    }
    It 'recusa versao fora do formato vX.Y.Z' {
        { Get-UrlArquivo 'estavel' 'v2.0.0/../../x' 'WinSecCheck.ps1' } | Should -Throw
    }
}

Describe 'Invoke-Carregador' {
    BeforeEach {
        $PastaApp = Join-Path $TestDrive ("app" + [guid]::NewGuid().ToString('N'))
        $ImpressaoDigitalLions = $CertA.Thumbprint
        $Canal = 'estavel'; $Versao = ''; $PermitirSemAssinatura = $false
        $ArgumentosWinSecCheck = @('-Modo', 'Auditoria')
        $script:Origem = New-ScriptTeste (Join-Path $TestDrive 'origem.ps1') $CertA
        Mock Invoke-WinSecCheck { 0 }
        Mock Invoke-WebRequest { Copy-Item $script:Origem $OutFile -Force }
    }

    It 'sem impressao digital e sem -PermitirSemAssinatura nao baixa nem executa' {
        $ImpressaoDigitalLions = ''
        Invoke-Carregador | Should -Be 1
        Should -Invoke Invoke-WebRequest -Times 0
        Should -Invoke Invoke-WinSecCheck -Times 0
    }
    It 'executa a versao baixada quando assinada pela Lions' {
        Invoke-Carregador | Should -Be 0
        Should -Invoke Invoke-WinSecCheck -Times 1 -ParameterFilter { $Caminho -like "$PastaApp*" }
    }
    It 'devolve o codigo de saida do WinSecCheck' {
        Mock Invoke-WinSecCheck { 3 }
        Invoke-Carregador | Should -Be 3
    }
    It 'recusa versao baixada assinada por outro certificado' {
        $script:Origem = New-ScriptTeste (Join-Path $TestDrive 'origemB.ps1') $CertB
        Invoke-Carregador | Should -Be 1
        Should -Invoke Invoke-WinSecCheck -Times 0
    }
    It 'sem GitHub e sem copia local sai com 1 sem executar' {
        Mock Invoke-WebRequest { throw 'sem rede' }
        Invoke-Carregador | Should -Be 1
        Should -Invoke Invoke-WinSecCheck -Times 0
    }
    It 'sem GitHub e com copia local alterada sai com 1 sem executar' {
        New-Item -ItemType Directory -Path $PastaApp -Force | Out-Null
        $local = New-ScriptTeste (Join-Path $PastaApp 'WinSecCheck.ps1') $CertA
        Add-Content -Path $local -Value '# alterado'
        Mock Invoke-WebRequest { throw 'sem rede' }
        Invoke-Carregador | Should -Be 1
        Should -Invoke Invoke-WinSecCheck -Times 0
    }
    It 'canal piloto com a API indisponivel usa a copia local verificada' {
        $Canal = 'piloto'
        New-Item -ItemType Directory -Path $PastaApp -Force | Out-Null
        [void](New-ScriptTeste (Join-Path $PastaApp 'WinSecCheck.ps1') $CertA)
        Mock Invoke-RestMethod { throw '403 rate limit' }
        Invoke-Carregador | Should -Be 0
        Should -Invoke Invoke-WinSecCheck -Times 1
        Should -Invoke Invoke-WebRequest -Times 0
    }
    It 'repassa argumento com espaco como um unico valor' {
        $ArgumentosWinSecCheck = @('-Modo', 'Auditoria', '-PastaSaida', 'C:\Pasta X')
        Invoke-Carregador | Should -Be 0
        Should -Invoke Invoke-WinSecCheck -Times 1 -ParameterFilter { $Argumentos -contains 'C:\Pasta X' -and $Argumentos.Count -eq 4 }
    }
    It '-PermitirSemAssinatura executa arquivo sem assinatura (somente laboratorio)' {
        $ImpressaoDigitalLions = ''; $PermitirSemAssinatura = $true
        $script:Origem = New-ScriptTeste (Join-Path $TestDrive 'semAss.ps1') $null
        Invoke-Carregador | Should -Be 0
        Should -Invoke Invoke-WinSecCheck -Times 1
    }
}

Describe 'Invoke-WinSecCheck' {
    It 'executa o script em Windows PowerShell, repassa argumentos e devolve o codigo' {
        $saida = Join-Path $TestDrive 'arg.txt'
        $alvo = New-ScriptTeste (Join-Path $TestDrive 'filho.ps1') $null "param([string]`$PastaSaida) Set-Content -Path '$saida' -Value `$PastaSaida; exit 7"
        Invoke-WinSecCheck $alvo @('-PastaSaida', 'C:\Pasta X') | Should -Be 7
        (Get-Content $saida) | Should -Be 'C:\Pasta X'
    }
}

Describe 'Pasta do carregador protegida' {
    BeforeEach {
        $PastaApp = Join-Path $TestDrive ("prot" + [guid]::NewGuid().ToString('N'))
        $ImpressaoDigitalLions = $CertA.Thumbprint
        $Canal = 'estavel'; $Versao = ''; $PermitirSemAssinatura = $false
        $ArgumentosWinSecCheck = @()
        $script:Origem = New-ScriptTeste (Join-Path $TestDrive 'origemP.ps1') $CertA
        Mock Invoke-WinSecCheck { 0 }
        Mock Invoke-WebRequest { Copy-Item $script:Origem $OutFile -Force }
    }

    It 'apos executar, so Administradores e SYSTEM tem acesso a pasta' {
        Invoke-Carregador | Should -Be 0
        $acl = Get-Acl -LiteralPath $PastaApp
        $acl.AreAccessRulesProtected | Should -BeTrue
        $sids = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
        ($sids -join ',') | Should -Be 'S-1-5-18,S-1-5-32-544'
    }

    It 'copia local criada por outro usuario e descartada e nao executa' {
        New-Item -ItemType Directory -Path $PastaApp -Force | Out-Null
        [void](New-ScriptTeste (Join-Path $PastaApp 'WinSecCheck.ps1') $CertA)
        Mock Get-DonoSid { 'S-1-5-32-545' } -ParameterFilter { $Caminho -like '*WinSecCheck.ps1' }
        Mock Invoke-WebRequest { throw 'sem rede' }
        Invoke-Carregador | Should -Be 1
        Should -Invoke Invoke-WinSecCheck -Times 0
    }
}

Describe 'Ajustes 2.0.1 do carregador' {
    It 'saida redirecionada (como no Tactical) chega em UTF-8 com acentos' {
        $filho = Join-Path $TestDrive 'acento.ps1'
        Set-Content -Path $filho -Encoding Ascii -Value 'Write-Host ("Remo" + [char]0x00E7 + [char]0x00E3 + "o")'
        $carregador = Join-Path $Raiz 'tactical\WinSecCheck-Tactical.ps1'
        $pai = Join-Path $TestDrive 'pai.ps1'
        Set-Content -Path $pai -Encoding Ascii -Value @"
`$env:WINSECCHECK_TESTE = '1'
. '$carregador'
Set-SaidaUtf8
[void](Invoke-WinSecCheck '$filho' @())
"@
        $saida = Join-Path $TestDrive 'saida.txt'
        $p = Start-Process powershell.exe -PassThru -WindowStyle Hidden -RedirectStandardOutput $saida -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $pai)
        $null = $p.Handle
        if (-not $p.WaitForExit(120000)) { $p.Kill(); throw 'passou de 120 s' }
        $texto = [IO.File]::ReadAllText($saida, [Text.Encoding]::UTF8)
        $esperado = 'Remo' + [char]0x00E7 + [char]0x00E3 + 'o'
        $texto | Should -Match $esperado
    }

    It 'sem versao estavel publicada, a mensagem orienta usar -Versao ou -Canal piloto' {
        $PastaApp = Join-Path $TestDrive ('hint' + [guid]::NewGuid().ToString('N'))
        $ImpressaoDigitalLions = $CertA.Thumbprint
        $Canal = 'estavel'; $Versao = ''; $PermitirSemAssinatura = $false; $ArgumentosWinSecCheck = @()
        Mock Invoke-WebRequest { throw 'A conexao foi fechada de modo inesperado.' }
        Mock Invoke-WinSecCheck { 0 }
        $out = @(Invoke-Carregador 6>&1)
        ($out | Out-String) | Should -Match '-Canal piloto'
        ($out | Out-String) | Should -Match '-Versao'
        $out[-1] | Should -Be 1
    }
}
