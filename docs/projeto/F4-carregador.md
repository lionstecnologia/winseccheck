# F4 — Carregador e instalador por assinatura

**Pré-requisito:** F3. **Critério de pronto:** PR com a impressão digital em `tactical/WinSecCheck-Tactical.ps1` e `install.ps1`, `ci` verde.

O código já está pronto: baixa de releases, canais `estavel`/`piloto`, `-Versao`, recusa sem assinatura da Lions, cópia local verificada, pasta só de Administradores/SYSTEM.
Falta: gravar `$ImpressaoDigitalLions` nos dois arquivos (mesmo valor). Enquanto vazia, ambos se recusam a executar.
