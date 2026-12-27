# Modo Otimizar — desenho (aprovado pela Lions em 26/12/2026)

## Por que
A maior parte das reclamações é "computador lento". Ao verificar, há muita RAM e CPU em uso
sem o usuário estar usando nada. Meta da Lions: reduzir o consumo em repouso (ex.: CPU ~50%
menor onde ela é alta) e o técnico resolver com **um clique** no Tactical, sem digitar argumentos.

## O que é
- `-Modo Otimizar`: uma execução que **mede em repouso, otimiza tudo, remove os apps indesejados
  da Store e limpa temporários**. Guarda a medição de antes; o próximo Diagnóstico (Auditoria)
  mostra antes x agora.
- Três cadastros prontos no Tactical, com argumentos salvos: Diagnóstico (`-Modo Auditoria`),
  Otimizar (`-Modo Otimizar -Forcar`), Desfazer (`-Modo Desfazer -Forcar`).

## Medição em repouso
- Duração: 180 s (`$Config.SegundosMedicao`), 5 s com `-Rapido`. A reavaliação logo após aplicar
  usa 10 s (só confere o que mudou; a melhoria real é medida depois de reiniciar).
- `svchost` separado por serviço (qual serviço consome).
- Agentes de suporte (Tactical, MeshCentral, Wazuh, GLPI, AnyDesk, DWService) numa linha à parte:
  o script nunca os desliga; a decisão sobre agente duplicado é da Lions.
- Arquivo `medicao-repouso.json` em `%ProgramData%\WinSecCheck` (protegido por `Protect-Pasta`).

## Otimizações (todas com Desfazer)
Existentes: Defender 30% de CPU nas varreduras; processos em segundo plano (políticas);
inicialização; efeitos visuais; energia; paginação; temporários; disco.
Novas:
- Políticas: `AllowTelemetry=1` (mínimo permitido no Pro) e `DODownloadMode=0` (sem enviar
  atualizações para outros PCs; o Windows Update continua normal — modo 100 é proibido pela
  Microsoft por causar falhas).
- Serviços e tarefas: DiagTrack desativado; tarefas de telemetria/compatibilidade desativadas
  (se existirem); SysMain desativado **só** com disco do sistema mecânico (HDD).
- Desfazer ganha os tipos `Servico` (tipo de inicialização e estado) e `TarefaAtiva`.

## Fora (decisões)
- Apps em segundo plano (política AppPrivacy): **fora**. Atinge Teams novo e WhatsApp da Store
  (notificações com janela fechada), grave nos clientes.
- Indexação de pesquisa: fora (quebra a busca do Outlook).
- Política do Copilot: descontinuada no 24H2; em vez dela, o app `Microsoft.Copilot` entra na
  lista de remoção.
- Nunca: Defender, Windows Update, firewall, BFE, agentes Lions (regra 3).

## Exceção aprovada à regra 4
A remoção dos apps da Store dentro do Otimizar não tem Desfazer (reinstalar pela Store). A Lions
aprovou para ter um clique só. A lista de protegidos (`$AppxProtegidos`) continua valendo.

## Validação
CI (Pester) → VM de laboratório (medir, aplicar, reiniciar, medir, desfazer) → cliente piloto
(medir antes, aplicar fora do expediente, medir no dia seguinte). Sem redução real: Desfazer e ajustar.
