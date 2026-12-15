# OpenRide — Guia Rápido: Ligar Disparo Real no WhatsApp com Evolution API na Hostinger

Este guia liga o envio automático de alertas no WhatsApp (viagens avulsas por raio + destino encadeado + confirmação de corrida e Pix com os **2 links do Google Maps**) usando um container **Evolution API v2.3.8** isolado na sua própria VPS Hostinger (`R$ 0` por mensagem).

> **Regra de ouro anti-bloqueio:** use um **chip secundário / WhatsApp Business dedicado exclusivamente ao OpenRide**. Nunca conecte seu WhatsApp pessoal principal. O OpenRide já protege o chip com opt-in explícito do motorista, cooldown de 60s por motorista, deduplicação por pedido e limite de 15 motoristas mais próximos.

---

## Passo 1 — Adicionar as variáveis no `/srv/openride/deploy/.env` da VPS

Conecte na VPS da Hostinger via SSH e rode:

```bash
cd /srv/openride

cat <<EOF >> deploy/.env

# === Onda 8 — WhatsApp Real via Evolution API (rede privada openride_net) ===
OPENRIDE_PUBLIC_BASE_URL=https://openride.network
OPENRIDE_WHATSAPP_PROVIDER=evolution_api
OPENRIDE_WHATSAPP_EVOLUTION_URL=http://evolution-api:8080
OPENRIDE_WHATSAPP_EVOLUTION_INSTANCE=openride
OPENRIDE_WHATSAPP_EVOLUTION_APIKEY=$(openssl rand -hex 24)
EVOLUTION_DB_PASSWORD=$(openssl rand -hex 20)
EOF
```

Para ver a chave gerada (você vai colá-la no Manager da Evolution no Passo 3):

```bash
grep OPENRIDE_WHATSAPP_EVOLUTION_APIKEY deploy/.env
```

---

## Passo 2 — Subir a Evolution API junto com o OpenRide (sem expor na internet!)

```bash
cd /srv/openride
docker compose \
  -f deploy/docker-compose.prod.yml \
  -f deploy/docker-compose.vps.yml \
  -f deploy/docker-compose.evolution.yml \
  --env-file deploy/.env \
  up -d --build
```

Verifique se os 3 containers da Evolution (`openride-evolution-api`, `openride-evolution-postgres`, `openride-evolution-redis`) e o `openride-app` estão `Up`:

```bash
docker ps --format "table {{.Names}}\t{{.Status}}"
```

> **Segurança:** a Evolution API escuta apenas em `127.0.0.1:8080` dentro da VPS e na rede interna `openride_net`. Ninguém na internet pública consegue acessar a porta `8080`.

---

## Passo 3 — Escanear o QR Code com segurança via Túnel SSH (1 vez só)

No **terminal do seu computador Windows (PowerShell)**, abra um túnel SSH temporário:

```powershell
ssh -L 8080:127.0.0.1:8080 root@SEU_IP_HOSTINGER
```

Com esse terminal aberto:
1. Abra no Chrome do seu PC: `http://127.0.0.1:8080/manager`
2. Informe a API Key (`OPENRIDE_WHATSAPP_EVOLUTION_APIKEY` do Passo 1).
3. Clique em **New Instance** (Nova Instância):
   - **Name:** `openride` *(precisa bater exatamente com `OPENRIDE_WHATSAPP_EVOLUTION_INSTANCE=openride`)*
   - **Channel:** `Baileys` (WhatsApp Web)
4. Clique em **Connect / Get QR Code** e escaneie com o celular do chip dedicado do OpenRide (*WhatsApp → Aparelhos Conectados → Conectar aparelho*).
5. Assim que aparecer **Connected**, pode fechar o túnel SSH (`Ctrl + C`) — a sessão fica salva no volume Docker `evolution_instances`!

---

## Passo 4 — Testar direto pelo painel em produção!

1. Acesse **`https://openride.network/meu-painel`** com uma conta de motorista aprovada (CNH + EAR).
2. No cartão **📲 Alertas Automáticos no WhatsApp (Viagens Avulsas)**:
   - Veja o selo verde **`WhatsApp Ativo (Evolution API)`**;
   - Digite seu WhatsApp com DDD, escolha o raio (ex.: `10` km), marque **"Ativar envio automático"** e clique em **`Salvar Preferências de Alerta`**;
   - Clique em **`Enviar Teste no Meu WhatsApp`** — a mensagem de teste deve chegar no seu celular em ~2 segundos!

---

## Como desligar ou migrar para Meta Cloud API depois (zero mudança de código)
- **Desligar temporariamente:** mude `OPENRIDE_WHATSAPP_PROVIDER=disabled` no `deploy/.env` e recrie o container `openride`.
- **Migrar para Meta WhatsApp Cloud API oficial:** troque para `OPENRIDE_WHATSAPP_PROVIDER=meta_cloud`, preencha `WHATSAPP_PHONE_NUMBER_ID` e `WHATSAPP_ACCESS_TOKEN`, e derrube o overlay `docker-compose.evolution.yml`.
