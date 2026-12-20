# WinSecCheck

Auditoria de seguranca, diagnostico de lentidao e otimizacao para Windows 10/11,
com varredura somente leitura para computadores que atuam como servidor.

## Instalacao e execucao

Em um PowerShell como Administrador:

```powershell
irm https://raw.githubusercontent.com/lionstecnologia/winseccheck/v2.0.0/install.ps1 | iex
```

Com parametros:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lionstecnologia/winseccheck/v2.0.0/install.ps1))) -Modo Desempenho
```

O instalador baixa sempre a versao da tag indicada e so executa se o SHA256
do arquivo conferir com o hash gravado no `install.ps1`.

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

Cadastre no Scripts Manager (PowerShell, timeout 1800 s) o carregador `tactical/WinSecCheck-Tactical.ps1`.
Ele baixa o `WinSecCheck.ps1` do GitHub a cada execucao: atualizou o repositorio, o Tactical ja usa a
versao nova, sem reenviar arquivo. Use `-Ref main` (padrao, sempre a ultima versao) ou `-Ref v2.0.0`
(versao congelada). Preencha `$ImpressaoDigitalLions` no carregador assim que houver certificado de
assinatura de codigo: a partir dai so roda arquivo assinado pela Lions.

- `-Modo Auditoria`: somente leitura, pode rodar a qualquer momento.
- `-Modo Desempenho -Forcar`: aplica as otimizacoes sem perguntas.
- Sem `-Forcar`, nada que dependa de confirmacao e alterado (o script nao fica esperando resposta).
- Inicializacao, programas por usuario e efeitos visuais sao tratados em todos os usuarios com sessao aberta (HKEY_USERS), nao no perfil do SYSTEM.
- Com `-Forcar` ou como SYSTEM, se o ponto de restauracao falhar o script para antes de qualquer alteracao.
- Agentes Wazuh, Tactical, MeshCentral, VPN e backup nunca sao desativados na inicializacao.

Codigos de saida: `0` concluido, `1` erro, `2` menu pedido sem usuario.

## Publicar uma nova versao

1. Atualize `$Versao` no `WinSecCheck.ps1`.
2. Calcule os hashes: `Get-FileHash .\WinSecCheck.ps1, .\WinSecServer.ps1 -Algorithm SHA256`.
3. Grave os hashes e a nova tag em `install.ps1` (`$Versao`, `$HashEsperado`, `$HashServidor`) e no comando deste README.
4. Faca o commit e crie a tag (ex.: `v2.0.1`). Nao edite os arquivos pela interface web depois da tag.

## Servidor (WinSecServer.ps1)

Somente leitura. Alem das verificacoes de portas, firewall, banco de dados e backup,
mede CPU, memoria e latencia de disco, aponta banco de dados em HD mecanico,
o Defender verificando o processo do banco (causa comum de lentidao nas estacoes)
e erros de disco.
