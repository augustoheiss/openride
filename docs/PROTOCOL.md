# OpenRide Protocol Specification (`v0.1.0`)

**Perfil de Mobilidade Federada sobre A2A v1.0 + MCP**

## 1. Visão Geral
O **OpenRide** define um perfil aberto sobre dois padrões complementares:
- **A2A v1.0 (`@a2a-js/sdk`) — Camada Horizontal:** descoberta via `/.well-known/agent-card.json`, comunicação opaca entre `PassengerAgent` e `DriverAgent`s, e repasse federado (*handoff*) entre colegas de confiança.
- **MCP (`@modelcontextprotocol/sdk`) — Camada Vertical:** ferramentas locais determinísticas de cada motorista (roteamento, cálculo de rentabilidade em centavos, verificação e reserva atômica de agenda).

## 2. Extensão do `AgentCard` (Zero PII)
URI da extensão: `https://openride.dev/ext/mobility/v1`

Campos públicos permitidos:
- `protocolVersion`, `driverId`, `displayName`
- `serviceArea`: `{ city, state, coverageZones[] }`
- `vehicleClass`: `"sedan" | "suv" | "executive" | "van"`
- `acceptsScheduled`, `supportsHandoff`
- `compliance`: `{ hasEarDeclaration, hasAppInsuranceDeclaration, verificationLevel }`

**Proibido (LGPD Public-by-Design):** CPF, RG, CNH, placa, endereço residencial ou telefone pessoal no `AgentCard`. Validado em tempo de inicialização por `assertNoPiiInAgentCardMetadata`.

## 3. Envelopes de Ação A2A (`Part.$case = "data"`)
1. `openride.quote_request` — Solicitação de cotação agendada (`pickup`, `dropoff`, `scheduledAtIso`, `maxBudgetCents?`, `allowHandoff`).
2. `openride.handoff_request` — Repasse autenticado entre pares (`handoffId`, `originDriverId`, `hopCount`, `maxHops`, `visitedAgentIds[]`, `deadlineIso`, `referralCreditCents`, `rideRequest`). Exige Bearer JWT assinado na rede fechada.
3. `openride.counter_offer` — Contraproposta ou exceção (ex.: minutos extras de espera), sempre validada pelo **`PolicyGuard` determinístico** antes de gerar nova oferta.
4. `openride.confirm_booking` — Confirmação atômica com `idempotencyKey`, `quoteId`, `acceptedFareCents` e `paymentMethod` (`pix_direct` | `pix_scheduled`), enviada diretamente para `offer.providerUrl`.
5. `openride.cancel_booking` — Cancelamento auditado de reserva confirmada.

## 4. Máquina de Estados & Mapeamento A2A v1.0

| Estado OpenRide | A2A `TaskState` | Significado |
| :--- | :--- | :--- |
| `REQUESTED` | `TASK_STATE_SUBMITTED` | Solicitação recebida |
| `EVALUATING` / `HANDING_OFF` / `COUNTER_OFFERED` / `HELD` | `TASK_STATE_WORKING` | Processamento MCP, handoff paralelo ou lock de agenda |
| `QUOTED` | `TASK_STATE_INPUT_REQUIRED` | Oferta emitida aguardando aceite ou contraproposta |
| `CONFIRMED` | `TASK_STATE_COMPLETED` | Reserva gravada atomicamente + recibo Pix direto (`platformFeeCents = 0`) |
| `REJECTED` | `TASK_STATE_REJECTED` | Recusa determinística com `RejectionCode` auditável |
| `EXPIRED` | `TASK_STATE_FAILED` | TTL da cotação ou do hold vencido |
| `CANCELLED` | `TASK_STATE_CANCELED` | Cancelamento explícito |

## 5. Garantias de Segurança e Concorrência
- **Regra 90/10:** Fluxos dentro da política do motorista fecham com `llmTokensUsed === 0`.
- **PolicyGuard Soberano:** Qualquer proposta de `LlmNegotiationPort` passa por `validateProposedOffer`; violações de `minFareCents`, `minNetPerKmCents` ou `avoidZones` retornam `POLICY_FLOOR_VIOLATION`.
- **Anti-Loop no Handoff:** Rejeição imediata se `selfDriverId ∈ visitedAgentIds`, `hopCount > maxHops` ou relógio > `deadlineIso`, além de circuit breaker por peer.
- **Anti-Double-Booking:** Transação SQLite `BEGIN IMMEDIATE` + validação de interseção temporal + TTL em `HELD` + `idempotencyKey UNIQUE`.

## 6. Portas Hexagonais para Fase 2 (Piloto Real)
- `RoutingPort`: substituir `HaversineRouteEstimator` por Valhalla/OSRM (OpenStreetMap).
- `ScheduleLedgerPort`: substituir `SqliteScheduleLedger` por PostgreSQL/PostGIS.
- `PaymentPort`: plugar API Pix direta (Efí/Asaas/Open Finance) + mandatos criptográficos AP2 (FIDO Alliance).
- `LlmNegotiationPort`: plugar Gemini/OpenAI/Ollama com orçamento de tokens e fallback determinístico.
