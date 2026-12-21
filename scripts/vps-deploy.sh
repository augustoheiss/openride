#!/usr/bin/env bash
# OpenRide — Production VPS Deployment Script
# Executed via stdin over SSH by .github/workflows/deploy.yml (never passing secrets on argv).
# Set OPENRIDE_DEPLOY_LIB_ONLY=1 to source helper functions for unit testing in CI.

set -euo pipefail

upsert_env_var() {
  local env_file="$1"
  local var_name="$2"
  local raw_val="$3"
  local quote_single="${4:-0}"
  local tmp_file="${env_file}.tmp"

  (
    umask 077
    grep -v "^${var_name}=" "${env_file}" > "${tmp_file}" || true
    if [ -s "${tmp_file}" ] && [ -n "$(tail -c 1 "${tmp_file}")" ]; then
      printf '\n' >> "${tmp_file}"
    fi
    if [ "${quote_single}" = "1" ]; then
      printf "%s='%s'\n" "${var_name}" "${raw_val}" >> "${tmp_file}"
    else
      printf '%s=%s\n' "${var_name}" "${raw_val}" >> "${tmp_file}"
    fi
    chmod 600 "${tmp_file}"
    mv "${tmp_file}" "${env_file}"
  )
}

sync_optional_key() {
  local env_file="$1"
  local var_name="$2"
  local raw_b64="$3"
  if [ -n "${raw_b64}" ]; then
    local val
    val="$(printf '%s' "${raw_b64}" | base64 -d 2>/dev/null | tr -d '\r\n' || true)"
    if [ -z "${val}" ] || ! printf '%s' "${val}" | grep -Eq '^[A-Za-z0-9._:@/+=-]{6,256}$'; then
      echo "::error::Invalid ${var_name} secret format."
      return 1
    fi
    upsert_env_var "${env_file}" "${var_name}" "${val}" 0
    echo "Synced ${var_name} into ${env_file} (masked)."
  fi
}

sync_env_secrets() {
  local env_file="${1:-deploy/.env}"
  if [ ! -f "${env_file}" ]; then
    return 0
  fi

  if [ -n "${REVIEWER_EMAIL_B64:-}" ]; then
    local reviewer_email
    reviewer_email="$(printf '%s' "${REVIEWER_EMAIL_B64}" | base64 -d 2>/dev/null | tr -d '\r\n' || true)"
    if ! printf '%s' "${reviewer_email}" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'; then
      echo "::error::Invalid OPENRIDE_REVIEWER_ALERT_EMAIL secret format."
      return 1
    fi
    upsert_env_var "${env_file}" "OPENRIDE_REVIEWER_ALERT_EMAIL" "${reviewer_email}" 0
    echo "Synced OPENRIDE_REVIEWER_ALERT_EMAIL into ${env_file} (masked)."
  fi

  # NEVER wipe OPENRIDE_INVITE_CODE when the GitHub secret is unset (preserves VPS-configured invite gate!)
  if [ -n "${INVITE_CODE_B64:-}" ]; then
    local invite_code_val
    invite_code_val="$(printf '%s' "${INVITE_CODE_B64}" | base64 -d 2>/dev/null | tr -d '\r\n' || true)"
    if [ -z "${invite_code_val}" ] || ! printf '%s' "${invite_code_val}" | grep -Eq '^[A-Za-z0-9._:@/+=-]{3,128}$'; then
      echo "::error::Invalid OPENRIDE_INVITE_CODE secret format."
      return 1
    fi
    upsert_env_var "${env_file}" "OPENRIDE_INVITE_CODE" "${invite_code_val}" 0
    echo "Synced OPENRIDE_INVITE_CODE into ${env_file} (masked)."
  fi

  sync_optional_key "${env_file}" "OPENRIDE_TOMTOM_API_KEY" "${TOMTOM_KEY_B64:-}"
  sync_optional_key "${env_file}" "OPENRIDE_GEOAPIFY_API_KEY" "${GEOAPIFY_KEY_B64:-}"
  sync_optional_key "${env_file}" "OPENRIDE_LOCATIONIQ_API_KEY" "${LOCATIONIQ_KEY_B64:-}"
  sync_optional_key "${env_file}" "OPENRIDE_GOOGLE_CLIENT_ID" "${GOOGLE_CLIENT_ID_B64:-}"
  sync_optional_key "${env_file}" "OPENRIDE_GOOGLE_CLIENT_SECRET" "${GOOGLE_CLIENT_SECRET_B64:-}"

  if [ -n "${LEGAL_EMAIL_B64:-}" ]; then
    local legal_email
    legal_email="$(printf '%s' "${LEGAL_EMAIL_B64}" | base64 -d 2>/dev/null | tr -d '\r\n' || true)"
    if ! printf '%s' "${legal_email}" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'; then
      echo "::error::Invalid OPENRIDE_LEGAL_CONTACT_EMAIL secret format."
      return 1
    fi
    upsert_env_var "${env_file}" "OPENRIDE_LEGAL_CONTACT_EMAIL" "${legal_email}" 0
    echo "Synced OPENRIDE_LEGAL_CONTACT_EMAIL into ${env_file} (masked)."
  fi

  if [ -n "${OPERATOR_NAME_B64:-}" ]; then
    local op_name
    op_name="$(printf '%s' "${OPERATOR_NAME_B64}" | base64 -d 2>/dev/null | tr -d '\r\n' || true)"
    if [ "${#op_name}" -lt 2 ] || [ "${#op_name}" -gt 120 ] || printf '%s' "${op_name}" | grep -q "'"; then
      echo "::error::Invalid OPENRIDE_OPERATOR_NAME secret (must be 2-120 printable chars without single quotes)."
      return 1
    fi
    upsert_env_var "${env_file}" "OPENRIDE_OPERATOR_NAME" "${op_name}" 1
    echo "Synced OPENRIDE_OPERATOR_NAME into ${env_file} (masked)."
  fi

  if [ -n "${REVIEWER_PASS_B64:-}" ]; then
    local rev_pass
    rev_pass="$(printf '%s' "${REVIEWER_PASS_B64}" | base64 -d 2>/dev/null | tr -d '\r\n' || true)"
    # Support strong passwords with special symbols (!, $, #, %, &, *, ?, etc.), rejecting only single-quotes/control chars
    if [ "${#rev_pass}" -lt 12 ] || [ "${#rev_pass}" -gt 256 ] || printf '%s' "${rev_pass}" | grep -q "'"; then
      echo "::error::Invalid OPENRIDE_REVIEWER_PASSWORD secret (must be 12-256 printable chars without single quotes)."
      return 1
    fi
    upsert_env_var "${env_file}" "OPENRIDE_REVIEWER_PASSWORD" "${rev_pass}" 1
    echo "Synced OPENRIDE_REVIEWER_PASSWORD into ${env_file} (masked)."
  fi

  chmod 600 "${env_file}"
}

main() {
  # Always keep umask 022 for git pull / repo files; restrict umask 077 strictly to deploy/.env subshells!
  umask 022
  cd /srv/openride

  local compose_args=(
    -f deploy/docker-compose.prod.yml
    -f deploy/docker-compose.vps.yml
    --env-file deploy/.env
  )

  local prev_sha
  prev_sha="$(git rev-parse HEAD)"
  local has_rollback_image=0
  if docker image inspect openride-app:local >/dev/null 2>&1; then
    docker tag openride-app:local openride-app:rollback
    has_rollback_image=1
    echo "Tagged previous image openride-app:rollback (commit ${prev_sha})"
  fi

  # Preserve deploy/.env snapshot (0600) so automatic rollback restores both code and env
  local has_env_backup=0
  if [ -f deploy/.env ]; then
    (umask 077 && cp -p deploy/.env deploy/.env.bak && chmod 600 deploy/.env.bak)
    has_env_backup=1
  fi

  # Online atomic SQLite snapshot before pulling or running any DB migration (fail-closed!)
  if docker inspect -f '{{.State.Running}}' openride-app 2>/dev/null | grep -q '^true$'; then
    echo "Running pre-deploy atomic SQLite backup..."
    if ! docker exec openride-app sh -c 'if [ -f scripts/dist/scripts/backup-sqlite.js ]; then node scripts/dist/scripts/backup-sqlite.js --mode=real --data-dir=/app/data/pilot-real; else ./node_modules/.bin/tsx scripts/backup-sqlite.ts --mode=real --data-dir=/app/data/pilot-real; fi'; then
      if [ "${OPENRIDE_ALLOW_BACKUP_SKIP:-0}" != "1" ]; then
        echo "::error::Pre-deploy atomic SQLite backup FAILED! Aborting deploy to protect production data."
        exit 1
      fi
      echo "WARN: pre-deploy backup failed; continuing only because OPENRIDE_ALLOW_BACKUP_SKIP=1"
    fi
  fi

  rollback_deploy() {
    local reason="$1"
    echo "::error::${reason}"
    docker logs --tail 80 openride-app 2>&1 || true

    if [ "${has_env_backup}" -eq 1 ] && [ -f deploy/.env.bak ]; then
      mv deploy/.env.bak deploy/.env
      chmod 600 deploy/.env
      echo "Restored previous deploy/.env from deploy/.env.bak."
    fi

    if [ "${has_rollback_image}" -eq 1 ]; then
      echo ">>> Initiating automatic rollback to ${prev_sha} (openride-app:rollback)..."
      git reset --hard "${prev_sha}"
      chmod -R a+rX apps packages scripts
      docker tag openride-app:rollback openride-app:local
      docker compose "${compose_args[@]}" up -d --no-build openride backup || true

      local rolled_back=0
      local r rb_status
      for ((r = 1; r <= 15; r++)); do
        rb_status="$(docker inspect -f '{{.State.Health.Status}}' openride-app 2>/dev/null || echo "missing")"
        echo "Rollback attempt ${r}/15: openride-app health=${rb_status}"
        if [ "${rb_status}" = "healthy" ]; then
          rolled_back=1
          break
        fi
        sleep 3
      done
      if [ "${rolled_back}" -eq 1 ]; then
        echo ">>> Automatic rollback SUCCEEDED: production restored to ${prev_sha}."
      else
        echo "::error::Automatic rollback ALSO failed healthcheck! Manual VPS check required."
      fi
    else
      git reset --hard "${prev_sha}" || true
    fi
  }

  git fetch origin main
  git checkout main
  git pull --ff-only origin main
  # Guarantee readable static/app permissions before docker build (USER node inside container needs a+rX)
  chmod -R a+rX apps packages scripts

  if ! sync_env_secrets "deploy/.env"; then
    rollback_deploy "sync_env_secrets failed; reverting deploy/.env and git HEAD."
    exit 1
  fi

  if ! docker compose "${compose_args[@]}" up -d --build openride backup; then
    rollback_deploy "docker compose up --build failed; initiating automatic rollback."
    exit 1
  fi

  echo "Waiting for openride-app healthcheck..."
  local healthy=0
  local i status state
  for ((i = 1; i <= 20; i++)); do
    status="$(docker inspect -f '{{.State.Health.Status}}' openride-app 2>/dev/null || echo "missing")"
    state="$(docker inspect -f '{{.State.Status}}' openride-app 2>/dev/null || echo "missing")"
    echo "Attempt ${i}/20: openride-app state=${state} health=${status}"
    if [ "${status}" = "healthy" ]; then
      healthy=1
      break
    fi
    sleep 3
  done

  if [ "${healthy}" -eq 1 ]; then
    echo "Verifying live HTML & API routes inside openride-app..."
    if ! docker exec openride-app node -e 'const routes=["/healthz","/","/motoristas","/protocolo","/book","/meu-painel","/central","/termos","/robots.txt","/sitemap.xml","/sw.js","/api/public/config","/api/public/roles","/api/public/carpool/routes","/api/directory/discover","/.well-known/agent-card.json","/.well-known/openride-issuer.json","/.well-known/openride-revocations.json"]; Promise.all(routes.map(async (r)=>{const res=await fetch("http://127.0.0.1:4100"+r); console.log("POST-DEPLOY",r,"->",res.status); if(res.status!==200) throw new Error(r+" returned HTTP "+res.status);})).catch((err)=>{console.error(err); process.exit(1);});'; then
      echo "::error::Post-deploy HTML/API route verification failed!"
      healthy=0
    fi
  fi

  if [ "${healthy}" -ne 1 ]; then
    rollback_deploy "openride-app failed healthcheck or post-deploy verification; recent logs:"
    exit 1
  fi

  # Reload Caddy so any deploy/Caddyfile changes (e.g. www redirect) take effect without downtime
  if docker compose "${compose_args[@]}" ps --status running --services 2>/dev/null | grep -qx 'caddy'; then
    echo "Reloading Caddy reverse proxy config..."
    docker compose "${compose_args[@]}" exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile \
      || docker compose "${compose_args[@]}" up -d caddy \
      || echo "WARN: Caddy reload returned non-zero; check caddy logs."
  fi

  rm -f deploy/.env.bak || true
  docker image prune -f >/dev/null 2>&1 || true
  echo "DEPLOY_COMMIT=$(git rev-parse --short HEAD)"
  docker ps --format "table {{.Names}}\t{{.Status}}"
}

if [ "${OPENRIDE_DEPLOY_LIB_ONLY:-0}" != "1" ]; then
  main "$@"
fi
