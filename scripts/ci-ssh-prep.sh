#!/usr/bin/env bash
# OpenRide — Shared CI SSH Preparation, Pinned known_hosts Derivation & Diagnostics
# Sourced by .github/workflows/deploy.yml, .github/workflows/ops-vps-canary.yml,
# and unit-tested on every staging/PR run by scripts/ci-test-deploy-script.sh.

validate_ssh_port() {
  local raw_port="${1:-22}"
  if [ -z "${raw_port}" ]; then
    printf '22\n'
    return 0
  fi
  if ! printf '%s' "${raw_port}" | grep -Eq '^[0-9]{1,5}$' || [ "${raw_port}" -lt 1 ] || [ "${raw_port}" -gt 65535 ]; then
    echo "::error::Invalid VPS_SSH_PORT secret (must be a valid TCP port 1-65535)." >&2
    return 1
  fi
  printf '%s\n' "${raw_port}"
}

# Derives bidirectional pinned known_hosts entries from VPS_SSH_KNOWN_HOSTS (NEVER ssh-keyscan!):
# - Preserves original entries
# - Supports bare host/IP, [host]:port, comma-separated host,ip, and hashed |1|... entries
# - Always emits port-22 bare host AND [host]:<ssh_port> (when ssh_port != 22) so primary & fallback
#   ports both satisfy StrictHostKeyChecking=yes deterministically.
build_pinned_known_hosts() {
  local raw_known_hosts="$1"
  local ssh_port="$2"
  local out_file="$3"

  if [ -z "${raw_known_hosts}" ]; then
    echo "::error::VPS_SSH_KNOWN_HOSTS secret is required when connecting over SSH." >&2
    return 1
  fi

  local clean_port
  clean_port="$(validate_ssh_port "${ssh_port}")" || return 1

  printf '%s\n' "${raw_known_hosts}" | tr -d '\r' | awk -v p="${clean_port}" '
    function emit(line) {
      if (line != "" && !(line in seen)) {
        seen[line] = 1
        print line
      }
    }
    /^[[:space:]]*$/ || /^[[:space:]]*#/ { next }
    NF >= 3 {
      keytype = $2
      keydata = $3
      # Keep hashed known_hosts lines untouched (cannot rewrite port on HMAC-hashed hostnames)
      if ($1 ~ /^\|/) {
        emit($1 " " keytype " " keydata)
        next
      }
      n = split($1, hosts, ",")
      for (i = 1; i <= n; i++) {
        h = hosts[i]
        if (h == "") continue
        emit(h " " keytype " " keydata)
        bare = h
        if (bare ~ /^\[.+\]:[0-9]+$/) {
          sub(/^\[/, "", bare)
          sub(/\]:[0-9]+$/, "", bare)
        }
        if (bare != "" && bare !~ /^\[/ && bare !~ /\]/) {
          emit(bare " " keytype " " keydata)
          if (p != "22") {
            emit("[" bare "]:" p " " keytype " " keydata)
          }
        }
      }
    }
  ' > "${out_file}"

  if [ ! -s "${out_file}" ]; then
    echo "::error::VPS_SSH_KNOWN_HOSTS did not contain any valid host key entries." >&2
    return 1
  fi
}

setup_ci_ssh_dir() {
  local ssh_dir="$1"
  local ssh_key="$2"
  local raw_known_hosts="$3"
  local ssh_port="$4"

  if [ -z "${ssh_key}" ]; then
    echo "::error::VPS_SSH_KEY secret is required." >&2
    return 1
  fi

  mkdir -p "${ssh_dir}"
  chmod 700 "${ssh_dir}"

  (
    umask 077
    printf '%s\n' "${ssh_key}" | tr -d '\r' > "${ssh_dir}/id_ed25519"
    chmod 600 "${ssh_dir}/id_ed25519"
  )

  build_pinned_known_hosts "${raw_known_hosts}" "${ssh_port}" "${ssh_dir}/known_hosts" || return 1
  chmod 644 "${ssh_dir}/known_hosts"
}

build_ssh_retry_ports() {
  local ssh_port
  ssh_port="$(validate_ssh_port "${1:-22}")" || return 1
  if [ "${ssh_port}" != "22" ]; then
    printf '%s %s 22\n' "${ssh_port}" "${ssh_port}"
  else
    printf '22 22 22\n'
  fi
}

# Read-only TCP reachability probe for actionable diagnostics when ssh returns exit 255.
# Never prints secrets or private keys.
diagnose_ssh_tcp() {
  local host="$1"
  local primary_port="$2"
  local runner_ip
  runner_ip="$(curl -4 -sS --max-time 5 https://api.ipify.org 2>/dev/null || echo 'unknown')"
  echo "SSH diagnostics (runner IPv4=${runner_ip}):"

  local ports_to_check=("${primary_port}")
  if [ "${primary_port}" != "22" ]; then
    ports_to_check+=("22")
  fi

  local p
  for p in "${ports_to_check[@]}"; do
    if timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "${host}" "${p}" 2>/dev/null; then
      echo "  - TCP ${host}:${p} -> REACHABLE (if SSH failed with 255, check host key / auth / MaxStartups)"
    else
      echo "  - TCP ${host}:${p} -> UNREACHABLE / TIMEOUT (check Hostinger hPanel firewall, UFW, ssh.socket, or route filtering)"
    fi
  done
}
