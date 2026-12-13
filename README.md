# OpenRide

> **Protocolo aberto nativo A2A (Agent-to-Agent) + MCP para redes fechadas de motoristas particulares e corridas agendadas com handoff federado — comissão de plataforma `R$ 0,00`.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

## Por que o OpenRide existe?
Plataformas centralizadas retêm de **25% a 40%** do valor da corrida. Motoristas particulares já tentam fidelizar clientes pelo WhatsApp, mas perdem corridas porque não conseguem cotar rentabilidade real dirigindo nem repassar com segurança uma corrida quando já estão ocupados.

O **OpenRide** substitui o intermediário central por uma **federação de agentes soberanos**:
- Cada motorista roda seu próprio **DriverAgent (A2A Server v1.0)** com políticas privadas declarativas (tarifa/km, custo operacional, deslocamento vazio máximo, zonas evitadas, colegas de confiança).
- O agente acessa ferramentas locais determinísticas via **MCP (`@modelcontextprotocol/sdk`)**: estimativa de rota, calculadora em centavos inteiros e agenda SQLite atômica anti-*double-booking*.
- Quando o motorista titular está ocupado, seu agente aciona colegas confiáveis em paralelo via **A2A autenticado com JWT**, respeitando proteção anti-ciclo (`visitedAgentIds`, `maxHops`, timeout) e devolvendo a melhor oferta ao **PassengerAgent**.
- **Regra 90/10 de Economia de Tokens:** 100% do fluxo padrão roda sem gastar tokens de LLM (`llmTokensUsed = 0`). Quando o LLM entra em exceções, sua proposta passa obrigatoriamente pelo **`PolicyGuard` determinístico**, blindado contra *prompt injection*.

## Arquitetura (Monorepo v0.1)
```text
openride/
├── packages/
│   ├── protocol/           # @openride/protocol — Schemas Zod, máquina de estados, PolicyGuard, Ports, JWT PeerAuth
│   ├── mcp-driver-tools/   # @openride/mcp-driver-tools — McpServer real, HaversineRouteEstimator, SqliteScheduleLedger
│   └── agents/             # @openride/agents — DriverAgent (A2A v1.0), HandoffCoordinator, PassengerAgent, adaptadores LLM
├── apps/
│   └── simulator/          # Simulador CLI auditável + Console Web localhost (SSE)
├── tests/                  # Testes unitários, concorrência SQLite, segurança (prompt injection/JWT) e E2E HTTP A2A
└── docs/PROTOCOL.md        # Especificação técnica do perfil OpenRide v0.1
```

## Requisitos & Isolamento Local
- **Node.js `>= 22.5.0`** (usa `node:sqlite` nativo — sem compilação C++).
- Todas as dependências são instaladas localmente em `node_modules/` (isolamento local sem pacotes globais).

## Quickstart
```bash
# 1. Instalar dependências localmente
npm install

# 2. Verificar tipos e rodar toda a suíte (unitários, concorrência, segurança e E2E A2A)
npm run typecheck
npm test

# 3. Rodar o simulador auditável no terminal (3 servidores A2A reais + 4 cenários)
npm run sim:cli

# 4. Abrir o console web interativo em http://127.0.0.1:4090
npm run sim:web
```

## Governança, LGPD & Aviso Legal
- Consulte [docs/PROTOCOL.md](./docs/PROTOCOL.md), [SECURITY.md](./SECURITY.md) e [DISCLAIMER.md](./DISCLAIMER.md).
- O repositório utiliza **exclusivamente dados sintéticos/fictícios** nas fixtures de demonstração e bloqueia `.env*`, `.sqlite*` e pastas de dados operacionais via `.gitignore`.
- Licenciado sob **Apache-2.0** ([LICENSE](./LICENSE)).
