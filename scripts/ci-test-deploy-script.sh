#!/usr/bin/env bash
# CI validation & unit tests for scripts/vps-deploy.sh
# Runs syntax check (bash -n), static analysis (shellcheck), and isolated env/umask/validation tests.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_SCRIPT="${REPO_ROOT}/scripts/vps-deploy.sh"
SSH_PREP_SCRIPT="${REPO_ROOT}/scripts/ci-ssh-prep.sh"
SELF_SCRIPT="${REPO_ROOT}/scripts/ci-test-deploy-script.sh"

echo "=== 1. Syntax check (bash -n) ==="
bash -n "${DEPLOY_SCRIPT}"
bash -n "${SSH_PREP_SCRIPT}"
bash -n "${SELF_SCRIPT}"

echo "=== 2. Static lint (shellcheck) ==="
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -x -P "${REPO_ROOT}" -S warning "${DEPLOY_SCRIPT}" "${SSH_PREP_SCRIPT}" "${SELF_SCRIPT}"
  echo "shellcheck passed with zero warnings."
elif [ "${CI:-}" = "true" ]; then
  echo "::error::shellcheck is required in CI but was not found on PATH."
  exit 1
else
  echo "WARN: shellcheck not installed locally; skipping shellcheck outside CI."
fi

echo "=== 3. Guard against global umask 077 in main() before git pull ==="
if ! awk '/^main\(\)/,/^}/' "${DEPLOY_SCRIPT}" | grep -Eq '^[[:space:]]*umask[[:space:]]+0?22[[:space:]]*$'; then
  echo "::error::main() in ${DEPLOY_SCRIPT} must explicitly enforce 'umask 022' before git pull."
  exit 1
fi
if awk '/^main\(\)/,/^}/' "${DEPLOY_SCRIPT}" | grep -Eq '^[[:space:]]*umask[[:space:]]+0?77[[:space:]]*$'; then
  echo "::error::Found standalone 'umask 077' in main() of ${DEPLOY_SCRIPT}! Restrict umask 077 to deploy/.env subshells only."
  exit 1
fi

echo "=== 4. Unit tests for sync_env_secrets, permissions & input validation ==="
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${TMP_DIR}/deploy" "${TMP_DIR}/apps/pilot-gateway/public"
# Intentionally omit trailing newline to verify upsert_env_var inserts one cleanly
printf 'OPENRIDE_DOMAIN=pilot.openride.dev\nOPENRIDE_INVITE_CODE=KEEP-ME-123' > "${TMP_DIR}/deploy/.env"
chmod 600 "${TMP_DIR}/deploy/.env"

# Create a normal static asset file to verify umask does NOT leak from env sync
printf '<html>ok</html>\n' > "${TMP_DIR}/apps/pilot-gateway/public/index.html"
chmod 644 "${TMP_DIR}/apps/pilot-gateway/public/index.html"

export OPENRIDE_DEPLOY_LIB_ONLY=1
# shellcheck source=scripts/vps-deploy.sh
source "${DEPLOY_SCRIPT}"

REVIEWER_EMAIL_B64="$(printf '%s' 'ops-ci@example.test' | base64 | tr -d '\r\n')"
INVITE_CODE_B64=""
TOMTOM_KEY_B64="$(printf '%s' 'tomtom_synthetic_key_123456' | base64 | tr -d '\r\n')"
GEOAPIFY_KEY_B64=""
LOCATIONIQ_KEY_B64=""
REVIEWER_PASS_B64="$(printf '%s' 'Strong!Pass$2026#%&*?' | base64 | tr -d '\r\n')"
OPERATOR_NAME_B64="$(printf '%s' 'OpenRide Piloto Brasil' | base64 | tr -d '\r\n')"
LEGAL_EMAIL_B64="$(printf '%s' 'dpo-ci@example.test' | base64 | tr -d '\r\n')"
export REVIEWER_EMAIL_B64 INVITE_CODE_B64 TOMTOM_KEY_B64 GEOAPIFY_KEY_B64 LOCATIONIQ_KEY_B64 REVIEWER_PASS_B64 OPERATOR_NAME_B64 LEGAL_EMAIL_B64

sync_env_secrets "${TMP_DIR}/deploy/.env"

# Verify invite code was preserved when INVITE_CODE_B64 is empty
grep -qx 'OPENRIDE_INVITE_CODE=KEEP-ME-123' "${TMP_DIR}/deploy/.env" || {
  echo "::error::OPENRIDE_INVITE_CODE was wiped when secret was empty!"
  exit 1
}

# Verify special-char password stored single-quoted without expansion
grep -Fqx "OPENRIDE_REVIEWER_PASSWORD='Strong!Pass\$2026#%&*?'" "${TMP_DIR}/deploy/.env" || {
  echo "::error::OPENRIDE_REVIEWER_PASSWORD was not safely single-quoted!"
  exit 1
}
grep -Fqx "OPENRIDE_OPERATOR_NAME='OpenRide Piloto Brasil'" "${TMP_DIR}/deploy/.env" || {
  echo "::error::OPENRIDE_OPERATOR_NAME was not synced cleanly!"
  exit 1
}
grep -qx 'OPENRIDE_LEGAL_CONTACT_EMAIL=dpo-ci@example.test' "${TMP_DIR}/deploy/.env" || {
  echo "::error::OPENRIDE_LEGAL_CONTACT_EMAIL was not synced cleanly!"
  exit 1
}

# Verify email & optional API key synced
grep -qx 'OPENRIDE_REVIEWER_ALERT_EMAIL=ops-ci@example.test' "${TMP_DIR}/deploy/.env"
grep -qx 'OPENRIDE_TOMTOM_API_KEY=tomtom_synthetic_key_123456' "${TMP_DIR}/deploy/.env"

# Verify a newly created file AFTER sync_env_secrets still gets 0644 (no umask 077 leak!)
printf '<html>after</html>\n' > "${TMP_DIR}/apps/pilot-gateway/public/after.html"

if [ "$(uname -s)" = "Linux" ]; then
  ENV_PERM="$(stat -c '%a' "${TMP_DIR}/deploy/.env")"
  HTML_PERM="$(stat -c '%a' "${TMP_DIR}/apps/pilot-gateway/public/after.html")"
  echo "Verified Linux permissions: deploy/.env=${ENV_PERM}, public/after.html=${HTML_PERM}"
  if [ "${ENV_PERM}" != "600" ]; then
    echo "::error::Expected deploy/.env to be 600, got ${ENV_PERM}"
    exit 1
  fi
  if [ "${HTML_PERM}" != "644" ]; then
    echo "::error::Expected newly created HTML file to be 644 (umask leaked!), got ${HTML_PERM}"
    exit 1
  fi
fi

# Verify invalid single-quote password fails fast (non-zero exit)
if REVIEWER_PASS_B64="$(printf '%s' "Bad'Password1234" | base64 | tr -d '\r\n')" sync_env_secrets "${TMP_DIR}/deploy/.env" >/dev/null 2>&1; then
  echo "::error::sync_env_secrets accepted a single-quoted password!"
  exit 1
fi

# Verify invalid email fails fast (non-zero exit)
if REVIEWER_EMAIL_B64="$(printf '%s' "not-an-email" | base64 | tr -d '\r\n')" sync_env_secrets "${TMP_DIR}/deploy/.env" >/dev/null 2>&1; then
  echo "::error::sync_env_secrets accepted an invalid email!"
  exit 1
fi

echo "=== 5. Unit tests for scripts/ci-ssh-prep.sh (ports, pinned known_hosts & retry plan) ==="
# shellcheck source=scripts/ci-ssh-prep.sh
source "${SSH_PREP_SCRIPT}"

# Port validation
[ "$(validate_ssh_port "")" = "22" ]
[ "$(validate_ssh_port "22")" = "22" ]
[ "$(validate_ssh_port "2222")" = "2222" ]
for BAD_PORT in "0" "65536" "abc" "2222;id" "-1" "22 2222"; do
  if validate_ssh_port "${BAD_PORT}" >/dev/null 2>&1; then
    echo "::error::validate_ssh_port accepted invalid port '${BAD_PORT}'!"
    exit 1
  fi
done

# Retry plan
[ "$(build_ssh_retry_ports "2222")" = "2222 2222 22" ]
[ "$(build_ssh_retry_ports "22")" = "22 22 22" ]

# Bidirectional pinned known_hosts derivation (bare IP -> [ip]:2222, bracketed [ip]:2222 -> bare IP, comma lists, comments)
SYNTH_KEY="AAAAC3NzaC1lZDI1NTE5AAAAISyntheticUnitTestKeyOnly00000000000000"
SSH_TEST_DIR="${TMP_DIR}/ssh-from-bare"
setup_ci_ssh_dir "${SSH_TEST_DIR}" "SYNTHETIC-TEST-KEY-MATERIAL" "# comment line
198.51.100.10 ssh-ed25519 ${SYNTH_KEY}
example.test,198.51.100.20 ssh-ed25519 ${SYNTH_KEY}" "2222"

grep -Fqx "198.51.100.10 ssh-ed25519 ${SYNTH_KEY}" "${SSH_TEST_DIR}/known_hosts"
grep -Fqx "[198.51.100.10]:2222 ssh-ed25519 ${SYNTH_KEY}" "${SSH_TEST_DIR}/known_hosts"
grep -Fqx "example.test ssh-ed25519 ${SYNTH_KEY}" "${SSH_TEST_DIR}/known_hosts"
grep -Fqx "[example.test]:2222 ssh-ed25519 ${SYNTH_KEY}" "${SSH_TEST_DIR}/known_hosts"
grep -Fqx "198.51.100.20 ssh-ed25519 ${SYNTH_KEY}" "${SSH_TEST_DIR}/known_hosts"
grep -Fqx "[198.51.100.20]:2222 ssh-ed25519 ${SYNTH_KEY}" "${SSH_TEST_DIR}/known_hosts"
if grep -q "^#" "${SSH_TEST_DIR}/known_hosts"; then
  echo "::error::Comments should not leak into derived known_hosts!"
  exit 1
fi

# Reverse direction: secret already bracketed as [ip]:2222 MUST still derive port 22 bare host for fallback!
SSH_REV_DIR="${TMP_DIR}/ssh-from-bracketed"
setup_ci_ssh_dir "${SSH_REV_DIR}" "SYNTHETIC-TEST-KEY-MATERIAL" "[198.51.100.30]:2222 ssh-ed25519 ${SYNTH_KEY}" "2222"
grep -Fqx "[198.51.100.30]:2222 ssh-ed25519 ${SYNTH_KEY}" "${SSH_REV_DIR}/known_hosts"
grep -Fqx "198.51.100.30 ssh-ed25519 ${SYNTH_KEY}" "${SSH_REV_DIR}/known_hosts"

if [ "$(uname -s)" = "Linux" ]; then
  SSH_DIR_PERM="$(stat -c '%a' "${SSH_TEST_DIR}")"
  SSH_KEY_PERM="$(stat -c '%a' "${SSH_TEST_DIR}/id_ed25519")"
  SSH_KH_PERM="$(stat -c '%a' "${SSH_TEST_DIR}/known_hosts")"
  echo "Verified Linux SSH permissions: dir=${SSH_DIR_PERM}, key=${SSH_KEY_PERM}, known_hosts=${SSH_KH_PERM}"
  [ "${SSH_DIR_PERM}" = "700" ]
  [ "${SSH_KEY_PERM}" = "600" ]
  [ "${SSH_KH_PERM}" = "644" ]
fi

# Reject empty or comment-only known_hosts
if build_pinned_known_hosts "# only comment" "2222" "${TMP_DIR}/empty-kh" >/dev/null 2>&1; then
  echo "::error::build_pinned_known_hosts accepted comment-only input!"
  exit 1
fi

echo "All scripts/vps-deploy.sh & scripts/ci-ssh-prep.sh CI unit tests PASSED!"
