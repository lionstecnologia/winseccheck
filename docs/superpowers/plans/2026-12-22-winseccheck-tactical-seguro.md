# WinSecCheck seguro no Tactical RMM - plano de implementacao

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** So executar nos clientes, via Tactical, versoes do WinSecCheck revisadas, testadas e assinadas pela Lions, com reversao por argumento.

**Architecture:** Codigo-fonte na `main` (protegida, CI obrigatorio); tag gera release assinada no GitHub Actions com aprovacao manual; carregador cadastrado uma vez no Tactical baixa da release e so executa arquivo assinado pelo certificado da Lions.

**Tech Stack:** Windows PowerShell 5.1, Pester 5.6.1, PSScriptAnalyzer 1.23.0, GitHub Actions (`windows-latest`), Authenticode.

**Spec:** `docs/superpowers/specs/2026-12-22-winseccheck-tactical-seguro-design.md`

## Global Constraints

- Scripts rodam em Windows PowerShell 5.1 como SYSTEM; arquivos `.ps1` em ASCII, final de linha LF (`.gitattributes`).
- `WinSecCheck.ps1`, `WinSecServer.ps1` e `install.ps1` continuam na raiz.
- Variavel de ambiente de teste: `WINSECCHECK_TESTE=1` faz o script parar antes do bloco principal (so define funcoes e configuracao).
- Segredos do GitHub: `LIONS_PFX_BASE64` e `LIONS_PFX_SENHA`, somente no ambiente `assinatura`.
- Carregador: parametros `-Canal estavel|piloto` (padrao `estavel`), `-Versao vX.Y.Z`, `-PermitirSemAssinatura`; demais argumentos repassados.
- Nada roda sem assinatura valida da Lions, salvo `-PermitirSemAssinatura` explicito.
- Este ambiente nao tem PowerShell: a verificacao de cada tarefa e o workflow `ci` no GitHub, lido por `gh api repos/lionstecnologia/winseccheck/commits/<sha>/check-runs` e `.../check-runs/<id>/annotations`. Falhas de teste viram anotacoes `::error`.
- Passos que exigem a Lions (gerar certificado, criar ambiente e segredos, tag, protecao da branch, Tactical) nao sao tarefas do executor: ficam no runbook e sao pedidos ao usuario.

## Review Focus

1. Primeira execucao sem acesso ao GitHub e sem copia local: carregador sai com codigo 1 e nada executa. (Task 3)
2. Arquivo assinado e alterado depois (`HashMismatch`), ou assinado por outro certificado: recusado, inclusive a copia local. (Task 3)
3. Canal piloto com a API do GitHub indisponivel ou no limite de requisicoes (varias maquinas atras do mesmo IP): usa a copia local ja verificada, nao para. (Task 3)
4. Argumento com espaco repassado ao WinSecCheck (`-PastaSaida 'C:\Pasta X'`): chega inteiro. (Task 3)
5. Executando como SYSTEM sem usuario logado: efeitos visuais e inicializacao por usuario nao alteram nada nem falham. (Task 2)

---

### Task 1: Base de testes e workflow `ci`

**Files:**
- Modify: `WinSecCheck.ps1` (guarda de teste antes de `Start-Transcript`; atualizar `.NOTES` que ainda cita HKCU)
- Modify: `tactical/WinSecCheck-Tactical.ps1` (mesma guarda antes do bloco principal)
- Create: `PSScriptAnalyzerSettings.psd1`
- Create: `tests/Sintaxe.Tests.ps1`
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Produces: `if ($env:WINSECCHECK_TESTE -eq '1') { return }` em ambos os scripts, logo antes do bloco principal; workflow com job `ci` (nome exato, usado na protecao da branch).

- [ ] **Step 1: Escrever `tests/Sintaxe.Tests.ps1`**
  - `It 'sem erros de sintaxe: <arquivo>'` para cada `*.ps1` do repositorio (exceto `tests/`): `Parser::ParseFile` devolve 0 erros.
  - `It 'somente ASCII: <arquivo>'`: nenhum byte > 127.
  - `It 'PSScriptAnalyzer sem severidade Error: <arquivo>'`: `Invoke-ScriptAnalyzer -Settings PSScriptAnalyzerSettings.psd1 -Severity Error` vazio.
- [ ] **Step 2: Criar `PSScriptAnalyzerSettings.psd1`** excluindo `PSAvoidUsingWriteHost` e `PSUseShouldProcessForStateChangingFunctions` (estilo do projeto); demais regras padrao.
- [ ] **Step 3: Criar `.github/workflows/ci.yml`**: gatilhos `pull_request` e `push` em `main`; `runs-on: windows-latest`; `permissions: contents: read`; shell `powershell` (5.1); instala Pester 5.6.1 e PSScriptAnalyzer 1.23.0 com `-RequiredVersion`; roda `Invoke-Pester -Path tests -Output Detailed -PassThru`; para cada teste falho emite `::error file=<arquivo>::<nome>: <mensagem>`; sai com 1 se houver falha.
- [ ] **Step 4: Adicionar as guardas de teste** nos dois scripts.
- [ ] **Step 5: Commit, push e ler o check `ci`.** Esperado: `conclusion: success`.

### Task 2: Testes de regras de seguranca e funcoes do WinSecCheck

**Files:**
- Create: `tests/WinSecCheck.Tests.ps1`
- Modify: `WinSecCheck.ps1` somente se um teste revelar defeito.

**Interfaces:**
- Consumes: guarda `WINSECCHECK_TESTE` (Task 1). Carregar com `$env:WINSECCHECK_TESTE='1'; . "$PSScriptRoot\..\WinSecCheck.ps1" -PastaSaida $TestDrive` em `BeforeAll`.
- Usa do script: `$InicializacaoEssencial`, `$BloatwareAppx`, `$AppxProtegidos`, `$PoliticasMemoria`, `Confirmar`, `Set-RegValorComBackup`, `Undo-Otimizacoes`, `Get-PerfisCarregados`, `Set-EfeitosVisuaisDesempenho`.

- [ ] **Step 1: Testes de listas**
  - `$InicializacaoEssencial` casa com `wazuh-agent`, `TacticalRMM`, `MeshAgent`, `SecurityHealth`, `OneDrive`.
  - `$AppxProtegidos` casa com `Microsoft.WindowsStore`, `Microsoft.DesktopAppInstaller`, `Microsoft.SecHealthUI`, `MSTeams`, `Microsoft.OutlookForWindows`.
  - Nenhum nome de `$BloatwareAppx` (sem curinga) casa com `$AppxProtegidos`.
  - Nenhuma linha do script contem `DisableRealtimeMonitoring $true`, `Set-Service -Name wuauserv -StartupType Disabled` ou `Set-NetFirewallProfile -Enabled False`.
- [ ] **Step 2: Testes de funcoes**
  - `Confirmar` com `$script:ComoSystem = $true` e sem `-Forcar` devolve `$false` sem chamar `Read-Host` (mock que falha se chamado).
  - Ida e volta: `Set-RegValorComBackup 'HKCU:\Software\LionsTesteWSC' 'Valor' 7` sobre valor original 3, `Save-Desfazer`, `Undo-Otimizacoes` com `-Forcar` -> valor volta a 3; valor que nao existia volta a nao existir.
  - `Get-PerfisCarregados` devolve ao menos um perfil com `Raiz` comecando por `HKU:\S-1-5-21-`.
  - Review Focus 5: com `Mock Get-PerfisCarregados { @() }` e `$script:ComoSystem = $true`, `Set-EfeitosVisuaisDesempenho` nao lanca erro e nao chama `Set-RegValorComBackup`.
- [ ] **Step 3: Integracao somente leitura**: processo separado `powershell.exe -File WinSecCheck.ps1 -Modo Auditoria -Rapido -PastaSaida $TestDrive\aud` -> `$LASTEXITCODE` 0, um `relatorio_*.html` e um `relatorio_*.csv` criados.
- [ ] **Step 4: Push, ler `ci`; corrigir no script o que falhar** (cada correcao em commit proprio, explicando o defeito).
- [ ] **Step 5: Commit.**

### Task 3: Carregador por release, canais e assinatura

**Files:**
- Modify: `tactical/WinSecCheck-Tactical.ps1` (reescrita)
- Create: `tests/Carregador.Tests.ps1`

**Interfaces:**
- Produces:
  - `Get-UrlArquivo([string]$Canal, [string]$Versao, [string]$Arquivo) -> [string]`: `$Versao` -> `https://github.com/lionstecnologia/winseccheck/releases/download/$Versao/$Arquivo`; `estavel` -> `.../releases/latest/download/$Arquivo`; `piloto` -> consulta `https://api.github.com/repos/lionstecnologia/winseccheck/releases?per_page=1`, usa `tag_name`; se a consulta falhar, lanca erro.
  - `Test-AssinaturaLions([string]$Caminho, [string]$Impressao) -> [string]` (`$null` = aceito; senao o motivo). Aceita status `Valid`, `NotTrusted`, `UnknownError` somente com impressao igual; recusa `NotSigned`, `HashMismatch`, outros; tambem recusa erro de sintaxe.
  - Constante `$ImpressaoDigitalLions` (vazia ate a Task 5 da Lions); vazia + sem `-PermitirSemAssinatura` -> sai 1 antes de baixar.
  - Codigos de saida: o do WinSecCheck; 1 em qualquer recusa ou falha.
- [ ] **Step 1: Testes** (certificados criados no runner com `New-SelfSignedCertificate -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My`, removidos em `AfterAll`)
  - arquivo assinado pelo certificado A com impressao A -> `$null`.
  - sem assinatura -> motivo contem `NotSigned`/`sem assinatura`.
  - assinado por A e alterado depois -> motivo contem `HashMismatch`.
  - assinado por B, esperado A -> motivo contem `outro certificado`.
  - `Get-UrlArquivo 'estavel' '' 'WinSecCheck.ps1'` e com `Versao 'v2.0.0'` -> URLs exatas acima; `piloto` com `Mock Invoke-RestMethod { @(@{tag_name='v2.1.0'}) }` -> `.../download/v2.1.0/WinSecCheck.ps1`.
  - Review Focus 1: download falha (mock `Invoke-WebRequest` lanca) e sem copia local -> codigo 1, `powershell.exe` nunca chamado.
  - Review Focus 2: copia local alterada -> codigo 1.
  - Review Focus 3: `piloto` com `Invoke-RestMethod` lancando 403 e copia local valida -> executa a copia local.
  - Review Focus 4: argumentos `-PastaSaida 'C:\Pasta X'` chegam ao processo filho como um unico valor (mock do executor que registra os argumentos).
- [ ] **Step 2: Reescrever o carregador** separando `Invoke-Carregador` (fluxo) das funcoes acima, para os mocks; o processo filho e chamado por uma funcao `Invoke-WinSecCheck([string]$Caminho, [string[]]$Argumentos) -> [int]`.
- [ ] **Step 3: Push, `ci` verde. Commit.**

### Task 4: Instalador por assinatura

**Files:**
- Modify: `install.ps1`
- Create: `tests/Instalador.Tests.ps1`

**Interfaces:**
- Consumes: mesma regra de `Test-AssinaturaLions` (Task 3), copiada para dentro do `install.ps1` (ele roda sozinho via `irm | iex`, nao pode importar o carregador).
- [ ] **Step 1: Testes**: o texto do `install.ps1` nao contem `raw.githubusercontent.com` nem `$HashEsperado`; contem `releases/latest/download`; a funcao de assinatura, extraida pelo AST, passa os quatro casos de assinatura da Task 3.
- [ ] **Step 2: Trocar hashes fixos por verificacao de assinatura** e downloads para `releases/latest/download/<arquivo>`; elevacao reexecuta a partir da mesma URL de release.
- [ ] **Step 3: `ci` verde. Commit.**

### Task 5: Assinatura e release

**Files:**
- Create: `scripts/Novo-CertificadoLions.ps1` (a Lions roda uma vez, no computador dela)
- Create: `scripts/Assinar-Scripts.ps1`
- Create: `.github/workflows/release.yml`
- Create: `tests/Assinatura.Tests.ps1`

**Interfaces:**
- `Novo-CertificadoLions.ps1 -Saida <pasta>`: cria certificado `CN=Lions Tecnologia - Assinatura de Codigo`, tipo CodeSigning, RSA 3072, validade 3 anos, exporta `.pfx` com senha pedida por `Read-Host -AsSecureString` e `.cer`; imprime a impressao digital e o Base64 do PFX para o segredo; nunca grava a senha.
- `Assinar-Scripts.ps1 -CaminhoPfx <string> -Senha <SecureString> -Arquivos <string[]> -ImpressaoEsperada <string>`: assina com `Set-AuthenticodeSignature -HashAlgorithm SHA256 -TimestampServer http://timestamp.digicert.com`, confere cada assinatura (impressao igual) e lanca erro se alguma falhar.
- [ ] **Step 1: Teste**: com PFX gerado no runner, `Assinar-Scripts.ps1` assina copias dos 4 scripts e `Test-AssinaturaLions` (Task 3) aceita todas; com `-ImpressaoEsperada` errada, lanca erro. Servidor de carimbo de tempo substituivel por parametro `-ServidorCarimbo ''` no teste.
- [ ] **Step 2: `release.yml`**: gatilho `push` de tags `v*`; job `testes` reutiliza o mesmo conteudo do `ci`; job `assinar` com `needs: testes`, `environment: assinatura`, `permissions: contents: write`; decodifica `LIONS_PFX_BASE64` para `$env:RUNNER_TEMP`, assina, apaga o PFX em `if: always()`, gera `SHA256SUMS.txt`, cria release **pre-release** com `gh release create $tag --prerelease` e os 4 arquivos + `SHA256SUMS.txt`; confere que a tag aponta para um commit da `main`.
- [ ] **Step 3: `ci` verde. Commit.**

### Task 6: Contexto do projeto (CLAUDE.md, skills, agentes, fases, runbooks)

**Files:**
- Create: `CLAUDE.md`
- Create: `.claude/agents/revisor-seguranca.md`, `.claude/agents/testador-windows.md`, `.claude/agents/revisor-impacto-windows.md`
- Create: `.claude/skills/winseccheck-execucao-de-fase/SKILL.md`, `.claude/skills/winseccheck-mudanca/SKILL.md`, `.claude/skills/winseccheck-diagnostico/SKILL.md`, `.claude/skills/winseccheck-publicacao/SKILL.md`
- Create: `docs/projeto/README.md` (indice F0-F6 com status) e `docs/projeto/F0-levantamento.md` ... `docs/projeto/F6-encerramento.md`
- Create: `docs/tactical.md` (cadastro do carregador, argumentos, aneis, reversao, codigos de saida)
- Modify: `README.md`

- [ ] **Step 1:** `CLAUDE.md` com: objetivo; regras inegociaveis (do design: anti-objetivos); comandos de verificacao (check-runs); o que exige autorizacao da Lions; ponteiros para skills, agentes e fases.
- [ ] **Step 2:** agentes com `name`, `description` e ferramentas minimas: revisor de seguranca (somente leitura; checa execucao de codigo nao assinado, segredos, listas protegidas), testador (escreve testes Pester no padrao de `tests/`), revisor de impacto (somente leitura; reversibilidade e efeito em SYSTEM/sem usuario).
- [ ] **Step 3:** skills no padrao das skills Lions existentes (pre-requisitos, passos, verificacao, registro, autorizacoes).
- [ ] **Step 4:** fases F0-F6 com criterio de pronto e registro; F0 preenchida com a linha de base atual (main `66bcd15`, PR #1, sem tags, sem protecao).
- [ ] **Step 5:** teste em `tests/Documentacao.Tests.ps1`: todo `SKILL.md` e agente tem frontmatter `name` e `description`; `docs/tactical.md` cita os tres argumentos do carregador.
- [ ] **Step 6: `ci` verde. Commit. Abrir PR `projeto/seguranca-tactical` -> `main` (empilhado sobre o PR #1).**

## Depois do plano (com autorizacao da Lions, um item por vez)
1. Lions roda `scripts/Novo-CertificadoLions.ps1` e informa a impressao digital (nunca o PFX ou a senha no chat).
2. Criar ambiente `assinatura` com revisor e os dois segredos (Lions cola os valores).
3. Gravar a impressao digital no carregador e no instalador (PR).
4. Merge dos PRs; criar tag `v2.0.0`; aprovar o job de assinatura.
5. Aneis no Tactical conforme `docs/tactical.md`; promover a estavel apos uma semana.
6. Proteger `main` exigindo PR, check `ci` e 1 aprovacao.
