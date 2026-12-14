# OpenRide — Guia de Deploy Enxuto (Passo 2: Piloto com 1 Motorista Amigo) & Decisão Pós-Piloto (Passo 3)

Este guia documenta como publicar o **OpenRide v0.4 (`OPENRIDE_MODE=real`)** com **HTTPS automático**, **backup diário atômico do SQLite (`VACUUM INTO`)** e **custo mínimo**, focado em um piloto fechado de validação antes de qualquer escala maior.

---

## 1. Checklist de Prontidão (Já Implementado na v0.4)
- [x] **Modo Real limpo (`OPENRIDE_MODE=real`)**: inicia com 0 motoristas fictícios e 0 carros simulados.
- [x] **Sessões individuais `HttpOnly; SameSite=Strict`** (com `Secure` automático atrás do HTTPS do Caddy) e proteção `403` entre motoristas.
- [x] **Rate-limit anti-força-bruta** em `/api/auth/login` (`5` tentativas incorretas → `HTTP 429` por `15 min`).
- [x] **Gestão de colegas de handoff pelo `/meu-painel`** (anti-SSRF e anti-loop, sem editar JSON).
- [x] **Aviso transparente de agendamento direto** e regra de cancelamento visíveis antes da confirmação em `/book` e `/cadastro`.
- [x] **Cancelamento & Estorno Seguro**: padrão `Pagar no Embarque` (`R$ 0,00` taxa, zero custódia) + suporte a devolução automática via API Pix BCB (`PUT /v2/pix/{e2eid}/devolucao/{id}`) na conta do próprio motorista, com **bloqueio absoluto de cancelamento e estorno após a corrida iniciada/concluída**.
- [x] **Gate de Verificação CNH + EAR & Cofre LGPD (`v0.5`)**: em `OPENRIDE_MODE=real`, novos motoristas nascem bloqueados (`PENDING_DOCUMENTS`) até enviar a **CNH Digital (CDT)** e ter o **EAR** aprovado em `/admin/verificacao` (conferido gratuitamente via app oficial **Vio/SERPRO**). Os arquivos ficam cifrados em AES-256-GCM e são **apagados automaticamente do disco** após a decisão, com suspensão automática caso a CNH vença e suporte a código de convite (`OPENRIDE_INVITE_CODE`).
- [x] **Backup diário atômico SQLite (`npm run backup:sqlite`)** usando `VACUUM INTO` + `PRAGMA integrity_check`.
- [x] **Canal de Apoio Voluntário (`/apoiar`)**: opcional via `OPENRIDE_SUPPORT_PIX_KEY` no `.env` (gera QR Code SVG local + Pix Copia e Cola EMV para valor livre ou sugerido, totalmente isolado do pagamento das corridas).

---

## 2. Passo 2 — Subindo no Ar com Custo Minúsculo (`R$ 0` a `~R$ 30/mês`)

### Opções de Hospedagem Simples
| Opção | Custo Aproximado | Ideal Para |
| :--- | :--- | :--- |
| **VPS enxuta (Hetzner CX22 / DigitalOcean / Contabo)** + Docker + Caddy | `~R$ 25–35/mês` | Controle total, SQLite local persistente em volume, HTTPS automático e backup diário incluso via `docker-compose.prod.yml`. |
| **Fly.io / Railway / Render** (com volume persistente montado em `/app/data`) | `R$ 0` (crédito/teste) a `~R$ 30/mês` | Deploy em minutos direto do GitHub usando o `Dockerfile` da raiz. |
| **Domínio próprio (`.com.br` no Registro.br ou `.dev`)** | `~R$ 40/ano` | URL limpa com cadeado HTTPS para o motorista mandar no WhatsApp. |

### Subindo na VPS com 3 Comandos (HTTPS Automático via Caddy)
1. Aponte o registro DNS `A` do seu domínio (ex.: `piloto.seudominio.com.br`) para o IP da VPS.
2. Na VPS (com Docker instalado), crie o `.env` na pasta `deploy/` (nunca commite esse arquivo):
   ```bash
   OPENRIDE_DOMAIN=piloto.seudominio.com.br
   OPENRIDE_NETWORK_SECRET=$(openssl rand -hex 32)
   OPENRIDE_PIX_WEBHOOK_SECRET=$(openssl rand -hex 32)
   OPENRIDE_REVIEWER_PASSWORD=$(openssl rand -base64 24)
   OPENRIDE_KYC_VAULT_KEY=$(openssl rand -hex 32)
   OPENRIDE_BACKUP_RETENTION_DAYS=14
   ```
3. Suba o stack completo (OpenRide + Caddy HTTPS + Backup diário `VACUUM INTO`):
   ```bash
   cd deploy
   docker compose -f docker-compose.prod.yml --env-file .env up -d --build
   ```

### Roteiro de Teste Seguro de 2 Semanas (Sem Risco)
- **Não divulgue em redes sociais** nem abra para estranhos nesta fase.
- Cadastre apenas **1 motorista conhecido** em `/cadastro`, deixando o modo padrão **`Pagar no Embarque via Pix Direto`** (`R$ 0,00` taxa, zero dinheiro passando pela plataforma).
- Peça para ele testar o link `/book/<id>` com cerca de **5 clientes antigos dele** do WhatsApp durante **2 semanas**.
- Anote o feedback real de rua (clareza de botões no celular, tempo de resposta no 4G, facilidade para bloquear horários ou concluir corridas).

---

## 3. Passo 3 — Árvore de Decisão Após as 2 Semanas de Teste Real

Com dados reais de uso na mão (e zero achismo), escolha livremente o caminho que fizer sentido para você:

| Caminho | Quando Escolher | O que Fazer em Seguida |
| :--- | :--- | :--- |
| **Caminho A — Portfólio & Padrão Aberto** | Você quer manter custo zero, risco operacional zero e máximo impacto técnico/profissional. | Consolidar o repositório no GitHub e submeter a [RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md](./RFC-0001-OPENRIDE-MOBILITY-EXTENSION.md) nas discussões oficiais do protocolo **A2A (Linux Foundation)**. |
| **Caminho B — Grupo Fechado / Cooperativa** | O motorista amigo gostou e quer trazer 5–10 colegas de confiança para usar o **Handoff Federado** entre si. | Ativar o cadastro de colegas no `/meu-painel` para o grupo fechado, rachar o custo pequeno da VPS entre eles (mantendo `0%` de comissão por corrida) e opcionalmente conectar a API Pix individual de cada motorista para corridas pré-pagas. |
| **Caminho C — Produto Comercial Maior** | Há demanda clara e você decide investir como negócio estruturado. | Apenas neste estágio: estruturar CNPJ, assessoria jurídica/LGPD, verificação formal de documentos (KYC/CNH EAR/seguro APP) e split/escrow em Instituição de Pagamento regulada pelo BCB. |
