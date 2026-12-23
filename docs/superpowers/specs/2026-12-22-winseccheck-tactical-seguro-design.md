# WinSecCheck seguro no Tactical RMM - design

Data: 2026-12-22 | Aprovado por: Lions Tecnologia (chat, 2026-12-22)

## Intencao

O Tactical RMM da Lions executa o WinSecCheck como SYSTEM em todos os clientes. Uma
alteracao errada ou adulterada no GitHub vira, na execucao seguinte, codigo rodando com
privilegio maximo em toda a base. O objetivo e que so rode nos clientes o que a Lions
revisou, testou e assinou, e que qualquer versao possa ser revertida pelo Tactical.

Tambem queremos que o Claude acompanhe o projeto ao longo do tempo: contexto no
repositorio, skills e agentes que repetem o mesmo processo seguro a cada mudanca.

## Objetivos

1. Nenhum script chega a um cliente sem: pull request revisado, testes verdes e
   assinatura Authenticode com o certificado interno da Lions.
2. O carregador do Tactical e cadastrado uma vez e nunca precisa ser reenviado.
3. Toda versao nova passa por aneis: laboratorio, maquinas da Lions, clientes piloto,
   todos. Voltar uma versao = trocar um argumento no Tactical.
4. Projeto documentado em fases F0-F6 no padrao dos outros projetos da Lions, com
   `CLAUDE.md`, skills e agentes.

## Nao objetivos

- Reescrever o WinSecCheck ou mudar o que ele verifica/corrige.
- Distribuir para fora da Lions (por isso nao ha certificado publico).
- Automatizar o Tactical pela API (a configuracao no Tactical continua manual, com runbook).

## Anti-objetivos (falha mesmo que "funcione")

- Qualquer caminho em que codigo nao assinado rode como SYSTEM sem uma escolha explicita.
- Chave privada do certificado em texto no repositorio, em log ou em maquina de cliente.
- Mudanca que desligue Defender, Windows Update, firewall ou agentes Wazuh/Tactical/Mesh.
- Uma versao com defeito chegar a todos os clientes de uma vez.

## Restricoes

- Windows PowerShell 5.1, execucao como SYSTEM pelo Tactical.
- Repositorio publico no GitHub, GitHub Actions disponivel (runners Windows).
- Arquivos ficam na raiz (`WinSecCheck.ps1`, `WinSecServer.ps1`, `install.ps1`) para nao
  quebrar enderecos ja usados.
- Claude nao cria o certificado nem segredos: a chave privada e gerada e guardada pela
  Lions. Claude pede autorizacao antes de: proteger branch, criar ambiente/segredo,
  criar tag ou release, e qualquer acao fora de um pull request.

## Abordagens consideradas

| Abordagem | Troca | Decisao |
| --- | --- | --- |
| Certificado interno da Lions, assinatura no GitHub Actions com aprovacao manual | Sem custo; a chave fica num segredo do GitHub protegido por ambiente com revisor | Escolhida |
| Microsoft Trusted Signing | Chave nunca sai da nuvem; pago e exige validar a empresa | Futuro, se necessario |
| Certificado comercial com token fisico | Confiavel fora da Lions; custo anual e assinatura manual | Descartada |

Dentro da escolhida, a assinatura acontece no Actions (e nao no computador de um tecnico)
para que toda versao publicada tenha passado pelos mesmos testes e fique registrada.

## Design

### Fluxo de mudanca
1. Toda alteracao entra por pull request para `main`.
2. `main` protegida: exige PR, verificacao `ci` verde e 1 aprovacao; sem push direto nem
   force push.
3. Workflow `ci` (Windows): sintaxe de todos os `.ps1`, PSScriptAnalyzer (falha em
   severidade Error) e testes Pester.

### Testes (Pester 5)
- Regras de seguranca: listas protegidas contem Defender, Store, App Installer, Teams
  corporativo, agentes Wazuh/Tactical/Mesh; nenhuma interseccao entre "remover" e
  "proteger".
- Funcoes: `Confirmar` como SYSTEM sem `-Forcar` devolve nao; ida e volta
  `Set-RegValorComBackup` -> desfazer restaura o valor original; `Get-PerfisCarregados`.
- Integracao somente leitura: `-Modo Auditoria -Rapido` termina com codigo 0 e gera
  HTML e CSV.
- Carregador: aceita arquivo assinado pelo certificado esperado; recusa sem assinatura,
  alterado depois de assinado, ou assinado por outro certificado (certificados de
  teste criados no proprio runner).
- Para testar funcoes sem executar o script, o WinSecCheck e o carregador param antes do
  bloco principal quando `WINSECCHECK_TESTE=1`.

### Publicacao assinada
- Tag `vX.Y.Z` em `main` dispara o workflow `release`.
- O job de assinatura roda no ambiente `assinatura` (revisor obrigatorio: Lions) com o
  PFX e a senha em segredos desse ambiente.
- Assina `WinSecCheck.ps1`, `WinSecServer.ps1`, `install.ps1` e o carregador, confere as
  assinaturas, gera `SHA256SUMS.txt` e publica uma release **pre-release** (canal piloto).
- Promover para estavel = desmarcar pre-release (acao manual da Lions).

### Carregador do Tactical (`tactical/WinSecCheck-Tactical.ps1`)
- Baixa de releases, nunca do codigo-fonte (`raw`): o fonte nao e assinado.
- `-Canal estavel` (padrao): ultima release estavel. `-Canal piloto`: release mais nova,
  incluindo pre-release. `-Versao vX.Y.Z`: versao fixa (reversao).
- So executa se a assinatura for do certificado da Lions (impressao digital embutida).
  Sem impressao digital configurada, recusa, a menos que `-PermitirSemAssinatura`
  (apenas laboratorio).
- Copia local em `%ProgramData%\WinSecCheck\app` usada se o GitHub estiver fora do ar,
  conferida da mesma forma.
- Repassa os demais argumentos ao WinSecCheck e devolve o codigo de saida dele.

### Instalador (`install.ps1`)
- Mesmo modelo: baixa da release estavel e confere a assinatura pela impressao digital,
  substituindo os hashes fixos.
- Limite conhecido: o proprio `install.ps1` chega por `irm | iex` e nao tem a assinatura
  conferida; uso so em atendimento manual. Clientes gerenciados usam o carregador.

### Aneis no Tactical
Laboratorio (`-Versao` explicita) -> maquinas da Lions (`-Canal piloto`) -> clientes
piloto (`-Canal piloto`) -> todos (`-Canal estavel`). Uma semana em cada anel antes de
promover. Configuracao e runbook em `docs/tactical.md`.

### Contexto para o Claude
- `CLAUDE.md`: o que e o projeto, regras inegociaveis, como testar, quem autoriza o que.
- Skills em `.claude/skills/`: execucao de fase, mudanca, diagnostico, publicacao.
- Agentes em `.claude/agents/`: revisor de seguranca, testador, revisor de impacto no
  Windows.
- Fases em `docs/projeto/F0..F6`, com registro de cada execucao.

### Fases
| Fase | Entrega | Autorizacao da Lions |
| --- | --- | --- |
| F0 | Levantamento e linha de base | - |
| F1 | CLAUDE.md, skills, agentes, workflow `ci` | - |
| F2 | Testes Pester e correcoes que eles revelarem | - |
| F3 | Certificado interno, ambiente `assinatura`, workflow `release` | Gerar certificado; criar ambiente e segredos |
| F4 | Carregador e instalador por assinatura e canais | - |
| F5 | Primeira release e aneis no Tactical | Criar tag; promover a estavel; configurar Tactical |
| F6 | Protecao da `main`, runbooks, encerramento | Ativar protecao da branch |

## Decisoes deixadas ao executor
- Versoes exatas de Pester e PSScriptAnalyzer (fixar no workflow).
- Formato do registro de fases.
- Nomes finais das skills, seguindo o padrao `winseccheck-...`.
