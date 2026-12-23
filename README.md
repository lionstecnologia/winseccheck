# WinSecCheck

Auditoria de seguranca, diagnostico de lentidao e otimizacao para Windows 10/11,
com varredura somente leitura para computadores que atuam como servidor.

## Instalacao e execucao

Em um PowerShell como Administrador:

```powershell
irm https://github.com/lionstecnologia/winseccheck/releases/latest/download/install.ps1 | iex
```

Com parametros:

```powershell
& ([scriptblock]::Create((irm https://github.com/lionstecnologia/winseccheck/releases/latest/download/install.ps1))) -Modo Desempenho
```

O instalador baixa da ultima release estavel e so executa se o arquivo estiver
assinado com o certificado interno da Lions (impressao digital gravada no `install.ps1`).

O instalador detecta Windows Server (ou estacao com banco de dados/compartilhamentos)
e executa o `WinSecServer.ps1`, que nao altera nada.

## Modos do WinSecCheck.ps1

| Modo | O que faz |
|---|---|
| `Menu` (padrao) | Menu interativo |
| `Auditoria` | Seguranca + desempenho, somente leitura |
| `Corrigir` | Auditoria + correcoes de seguranca (`-OtimizarDesempenho` inclui desempenho) |
| `Desempenho` | Diagnostico de lentidao + otimizacoes, com nota antes/depois |
| `Completo` | Tudo: seguranca, desempenho, bloatware e limpeza |
| `Desfazer` | Reverte as otimizacoes de desempenho registradas |

Opcoes: `-Forcar` (sem perguntas), `-Rapido` (pula a consulta ao Windows Update,
o DISM de limpeza e reduz a medicao para 5 s), `-RemoverBloatware`, `-SemPontoRestauracao`.

## Diagnostico de desempenho

- Hardware: HD mecanico no disco do sistema e pouca memoria (maiores causas de lentidao)
- Medicao de 10 s: CPU, memoria, latencia e ocupacao do disco, processos que mais consomem
- Tempo de inicializacao e programas/drivers/servicos que a atrasam (log de diagnostico do Windows)
- Programas na inicializacao, com memoria usada e classificacao essencial/dispensavel
- Plano de energia, efeitos visuais, arquivo de paginacao
- Saude dos discos: desgaste do SSD, temperatura, erros de leitura, eventos de erro/timeout
- Otimizacao automatica de unidades (TRIM/desfragmentacao)
- Dispositivos com driver ausente ou com erro
- Carga de CPU das varreduras agendadas do Defender
- Espaco ocupado por temporarios, caches de navegador, despejos de memoria e Windows Update

## Otimizacoes (com confirmacao e reversiveis)

| Otimizacao | Como desfazer |
|---|---|
| Desativar programas na inicializacao (mesmo mecanismo do Gerenciador de Tarefas) | `-Modo Desfazer` |
| Plano de energia (Equilibrado em notebook, Alto desempenho em desktop) | `-Modo Desfazer` |
| Efeitos visuais para desempenho (mantem fontes suavizadas e miniaturas) | `-Modo Desfazer` |
| Limitar CPU das varreduras agendadas do Defender a 30% | `-Modo Desfazer` |
| Reativar otimizacao automatica de unidades, TRIM/desfragmentacao | `-Modo Desfazer` |
| Politicas de memoria: Edge sem Startup Boost e sem segundo plano, Widgets, Recall, sugestoes da web na busca, gravacao do Game Bar | `-Modo Desfazer` |
| Arquivo de paginacao automatico (quando estava desativado) | Manual |
| Limpeza avancada | Nao se aplica (arquivos descartaveis) |

Os valores originais ficam em `C:\ProgramData\WinSecCheck\desfazer_*.json`.
A Lixeira so e esvaziada com confirmacao e nunca com `-Forcar`.
Com `-Forcar`, so sao desativados na inicializacao os programas da lista
`$InicializacaoDispensavel`; antivirus, drivers e acesso remoto nunca sao tocados.

## Execucao pelo Tactical RMM (como SYSTEM)

Use o carregador assinado `WinSecCheck-Tactical.ps1` (baixe dos Assets da release). Cadastro, argumentos,
aneis de implantacao, reversao e codigos de saida: [docs/tactical.md](docs/tactical.md).

## Desenvolvimento e publicacao

- Toda mudanca por pull request; o check `ci` (Windows PowerShell 5.1, PSScriptAnalyzer e Pester) precisa passar.
- Nova versao: tag `vX.Y.Z` na `main` -> testes -> assinatura com aprovacao no ambiente `assinatura` ->
  release pre-release (canal piloto) -> promover a estavel.
- Contexto e regras para o Claude: [CLAUDE.md](CLAUDE.md). Fases do projeto: [docs/projeto](docs/projeto/README.md).

## Servidor (WinSecServer.ps1)

Somente leitura. Alem das verificacoes de portas, firewall, banco de dados e backup,
mede CPU, memoria e latencia de disco, aponta banco de dados em HD mecanico,
o Defender verificando o processo do banco (causa comum de lentidao nas estacoes)
e erros de disco.
