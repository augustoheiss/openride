# OpenRide v0.4 — Production Multi-Stage Dockerfile (Node >= 22.5 native node:sqlite)
FROM node:22-bookworm-slim AS builder
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json tsconfig.json ./
COPY packages ./packages
COPY apps ./apps
COPY scripts ./scripts

RUN npm ci
RUN npm run build
RUN npm prune --omit=dev

FROM node:22-bookworm-slim AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV OPENRIDE_MODE=real
ENV OPENRIDE_REQUIRE_PASSENGER_AUTH=true
ENV OPENRIDE_STRICT_RIDE_LIFECYCLE=true
ENV OPENRIDE_HOST=0.0.0.0
ENV OPENRIDE_TRUST_PROXY=1
ENV OPENRIDE_PILOT_PORT=4100

COPY --from=builder /app/package.json /app/package-lock.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages ./packages
COPY --from=builder /app/apps ./apps
COPY --from=builder /app/scripts ./scripts

RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg \
  && mkdir -p /app/data /app/vaults /app/backups \
  && chown -R node:node /app/data /app/vaults /app/backups \
  && chmod 700 /app/vaults /app/backups \
  && chmod -R a+rX /app/apps /app/packages /app/scripts
USER node

EXPOSE 4100
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4100/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "apps/pilot-gateway/dist/server.js", "--mode=real"]
