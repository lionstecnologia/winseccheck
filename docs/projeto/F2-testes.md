# F2 — Testes e correções

**Pré-requisito:** F1. **Critério de pronto:** suíte completa verde no `ci`.

Cobertura: listas protegidas, execução como SYSTEM, desfazer, auditoria real (somente leitura), carregador, instalador, assinatura, pastas protegidas, workflows.

Defeitos encontrados pelos testes e corrigidos:
- Desfazer com mais de um item falhava no PowerShell 5.1.
- Auditoria inteira parava quando o log de diagnóstico do Windows estava desativado.
- Carregador recusaria até arquivo corretamente assinado (arquivo temporário sem extensão `.ps1`).
- Pastas em ProgramData aceitavam arquivo plantado por usuário comum, executado depois como SYSTEM.
