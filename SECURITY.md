# Política de Segurança — OpenRide

**Data de referência:** 2026-12-12

## Princípios de Segurança do Protocolo
- **Zero PII no `AgentCard`:** Cartões de descoberta A2A publicados em `/.well-known/agent-card.json` não devem expor CPF, RG, CNH, placa, endereço residencial ou telefone pessoal.
- **Autenticação entre peers:** Requisições de handoff e descoberta privada em redes fechadas devem trafegar com JWT assinado (`PeerAuthPort` via `jose`) e segredos rotacionáveis fora do código-fonte.
- **Isolamento de LLM (`PolicyGuard`):** Qualquer saída produzida por modelos de linguagem é tratada como entrada não confiável e validada deterministicamente contra pisos financeiros e restrições de zona antes de gerar ofertas ou alterar a agenda.

## Reportando Vulnerabilidades
Não abra Issues públicas contendo exploits, chaves ou dados pessoais. Reporte vulnerabilidades de segurança de forma responsável diretamente ao mantenedor do repositório descrevendo passos de reprodução e impacto estimado.
