# OpenRide

> **Protocolo aberto nativo A2A (Agent-to-Agent v1.0) + MCP para redes fechadas de motoristas particulares e corridas agendadas com handoff federado — comissão de plataforma `R$ 0,00` e liquidação direta via Pix BR Code (BCB).**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

## Por que o OpenRide existe?
Plataformas centralizadas retêm de **25% a 40%** do valor da corrida. Motoristas particulares já constroem carteiras próprias pelo WhatsApp, mas perdem corridas porque não conseguem cotar rentabilidade real dirigindo nem repassar com segurança uma corrida quando já estão ocupados.

O **OpenRide** substitui o intermediário central por uma **federação de agentes soberanos**:
- Cada motorista roda seu próprio **DriverAgent (A2A Server v1.0)** com políticas privadas declarativas em disco (tarifa/km, custo operacional, deslocamento vazio máximo, zonas evitadas, colegas confiáveis).
- O agente acessa ferramentas locais determinísticas via **MCP (`@modelcontextprotocol/sdk`)**: estimativa de rota (`OsrmRoutingAdapter` com fallback automático para `HaversineRouteEstimator`), calculadora em centavos inteiros e agenda SQLite persistente anti-*double-booking*.
- Quando o titular está ocupado, seu agente aciona colegas confiáveis em paralelo via **A2A autenticado com JWT**, respeitando proteção anti-ciclo (`visitedAgentIds`, `maxHops`, timeout e circuit breaker) e devolvendo a melhor oferta ao passageiro.
- **Liquidação Direta Pix (`BrCodePixPaymentAdapter`):** gera **Pix Copia e Cola EMV oficial do Banco Central (CRC16-CCITT)** direto na conta do motorista — taxa de plataforma `R$ 0,00` e zero taxa de gateway.
- **Regra 90/10 de Economia de Tokens:** 100% do fluxo padrão (incluindo parser PT-BR de frase livre) roda sem gastar tokens de LLM (`llmTokensUsed = 0`). Quando o LLM entra em exceções, sua proposta passa obrigatoriamente pelo **`PolicyGuard` determinístico**, blindado contra *prompt injection*.

## Arquitetura (Monorepo v0.4)
```text
openride/
├── packages/
│   ├── protocol/               # @openride/protocol — Schemas Zod, política de cancelamento/reembolso, GeocodingPort, PolicyGuard, Pix BR Code EMV, AP2 Ed25519, JWT PeerAuth
│   ├── mcp-driver-tools/       # @openride/mcp-driver-tools — McpServer, OsmBrazilGeocoder (sem API key), OSRM+Haversine, SqliteScheduleLedger WAL + booking_settlements, BcbPixApiPaymentAdapter
│   ├── telemetry/              # @openride/telemetry — Uber H3 Res-9, corredores viários, contagem diária anti-dupla-contagem (LGPD anônima)
│   ├── directory/              # @openride/directory — Diretório Federado A2A (verificação AgentCard, anti-SSRF, busca H3 gridDisk, sync entre nós)
│   └── agents/                 # @openride/agents — DriverAgent (A2A v1.0 + AP2 Verifier), policy-loader atômico, HandoffCoordinator, PassengerAgent
├── apps/
│   ├── simulator/              # Simulador CLI auditável + Console Web SSE + runner de interop TS ↔ Python
│   └── pilot-gateway/          # PWA Instalável: /map, /cadastro, /meu-painel (Cookie HttpOnly, colegas de handoff, concluir/cancelar), /book (busca Brasil, aviso legal, cancelamento/estorno) e webhooks
├── deploy/ & Dockerfile        # Stack de produção enxuto com Caddy HTTPS automático e backup diário SQLite (VACUUM INTO)
├── scripts/backup-sqlite.ts    # Backup online atômico SQLite com PRAGMA integrity_check e retenção configurável
├── interop/
│   └── python-passenger/       # Cliente A2A v1.0 em Python (a2a-sdk em .venv) provando interoperabilidade real com servidores TS
├── tests/                      # Unitários, Cancelamento/Estorno Pix e2eid, Hardening (rate-limit 429, SSRF, backup), Clean-Room Hygiene Gate, H3, AP2 e E2E A2A
└── docs/
    ├── PROTOCOL.md             # Visão técnica do perfil OpenRide
    ├── RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md  # Especificação normativa RFC 2119 (candidata a experimental-ext-mobility no A2A)
    └── DEPLOY-PILOTO-1-MOTORISTA.md             # Guia de deploy barato com HTTPS e piloto controlado de 2 semanas
```

## Requisitos & Isolamento Local
- **Node.js `>= 22.5.0`** (usa `node:sqlite` nativo — sem compilação C++). Dependências isoladas em `node_modules/`.
- **Python `>= 3.10`** (opcional, apenas para `interop/python-passenger`, isolado em `.venv/`).

## Quickstart
```bash
# 1. Instalar dependências Node localmente
npm install

# 2. Verificar tipos, compilar workspaces e rodar toda a suíte de testes
npm run typecheck
npm run build
npm test

# 3. Rodar o simulador auditável no terminal (3 servidores A2A reais + 4 cenários)
npm run sim:cli

# 4. Abrir o console web do simulador em http://127.0.0.1:4090
npm run sim:web

# 5A. Subir o Pilot Gateway em MODO REAL (limpo: 0 motoristas fictícios, 0 carros simulados, gate CNH + EAR ativo)
npm run pilot:real
#   -> Mapa Vivo Brasil:       http://127.0.0.1:4100/map
#   -> Cadastrar Motorista:    http://127.0.0.1:4100/cadastro
#   -> Meu Painel Privado:     http://127.0.0.1:4100/meu-painel
#   -> Revisor CNH/EAR (LGPD): http://127.0.0.1:4100/admin/verificacao
#   -> Agendar Corrida:        http://127.0.0.1:4100/book
#   -> Apoie o Projeto (Pix):  http://127.0.0.1:4100/apoiar  (quando OPENRIDE_SUPPORT_PIX_KEY estiver definido no .env)

# 5B. Subir o Pilot Gateway em MODO DEMO (com 3 motoristas sintéticos Alfa/Beta/Gamma e frota simulada para testes)
npm run pilot:start

# 6. Gerar backup online atômico de todos os bancos SQLite (VACUUM INTO + integrity_check)
npm run backup:sqlite

# 7. Testar interoperabilidade real TypeScript ↔ Python (a2a-sdk em .venv isolado)
python -m venv .venv
.venv/Scripts/python -m pip install -r interop/python-passenger/requirements.txt   # Linux/macOS: .venv/bin/python
npm run interop:python
```

## Apoie o OpenRide (100% Voluntário)
O OpenRide cobra **`R$ 0,00` de taxa de plataforma** — 100% do valor de cada corrida pertence ao motorista. Se você é motorista, passageiro ou entusiasta e quiser contribuir voluntariamente para bancar servidores, domínio, mapas e novos recursos conforme a rede cresce:
- **Chave Pix (e-mail):** `augustoheiss@gmail.com` *(contribuição voluntária — nunca utilize este Pix para pagar corridas)*
- Na aplicação web, a página **`/apoiar`** gera automaticamente **QR Code local (SVG offline)** e **Pix Copia e Cola EMV (valor livre ou valores sugeridos)** a partir da variável de ambiente `OPENRIDE_SUPPORT_PIX_KEY` no arquivo `.env` (permitindo que qualquer cooperativa auto-hospedada configure seu próprio fundo de manutenção sem editar código).

## Governança, LGPD & Aviso Legal
- Consulte [docs/RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md](./docs/RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md), [docs/PROTOCOL.md](./docs/PROTOCOL.md), [SECURITY.md](./SECURITY.md) e [DISCLAIMER.md](./DISCLAIMER.md).
- O repositório utiliza **exclusivamente dados sintéticos/fictícios** nas fixtures de demonstração e bloqueia `.env*`, `.venv/`, `data/`, `master-plan/` e `*.sqlite*` via `.gitignore`.
- Licenciado sob **Apache-2.0** ([LICENSE](./LICENSE)).
