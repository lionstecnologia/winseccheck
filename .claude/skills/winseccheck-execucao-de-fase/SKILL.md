---
name: winseccheck-execucao-de-fase
description: "Use ao executar qualquer fase (F0 a F6) do projeto WinSecCheck seguro no Tactical — \"executar F3\", \"próxima fase do winseccheck\", \"gerar certificado\", \"proteger a main\". Pré-requisitos, autorização, verificação e registro."
---

# Execução de fase — LIONS

Fases em `docs/projeto/` (índice em `docs/projeto/README.md`). Uma fase por vez, na ordem.

1. Ler a fase: pré-requisitos, passos, critério de pronto, autorizações.
2. Conferir os pré-requisitos (fase anterior com critério de pronto atendido). Faltou: parar e dizer o que falta.
3. Passos com autorização da Lions: pedir um por vez, dizendo exatamente o que será feito e onde. Sem "sim" explícito, não fazer.
4. Passos que o técnico executa (certificado, GitHub, Tactical): dar o passo a passo e esperar o retorno (prints ou saídas). Nunca pedir PFX, senha ou segredo — só a impressão digital.
5. Verificar o critério de pronto com evidência (check `ci`, release, saída do Tactical).
6. Registrar em `docs/projeto/registro.md`: data, fase, o que foi feito, evidência, quem autorizou. Atualizar o status no índice (PR).
