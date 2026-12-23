#!/usr/bin/env bash
# ==============================================================================
# CT 130: Setup & Zero-Trust Hardening Script for Redis Broker (192.168.200.19)
# - Restricts port 6379 strictly to authorized service CTs via UFW + DOCKER-USER
# - Excludes CT 119 (challenge-host untrusted student labs) and CT 115 (frontend)
# - Generates users.acl from .env (with per-service least-privilege ACLs)
# Usage:
#   sudo bash setup-redis-broker.sh
#   bash setup-redis-broker.sh --render-acl
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

get_env_val() {
  local key="$1"
  grep -E "^${key}=" .env | head -n1 | cut -d'=' -f2- | tr -d '"\r\n[:space:]' || true
}

render_acl_from_env() {
  if [ ! -f .env ] && [ -f .env.example ]; then
    cp .env.example .env
    echo "[!] Created redis-broker/.env from .env.example — set passwords before running docker compose up."
  fi

  if [ ! -f .env ]; then
    echo "[!] Missing redis-broker/.env"
    exit 1
  fi

  local admin_pw health_pw auth_pw core_pw orch_pw sia_pw bank_pw
  admin_pw="$(get_env_val REDIS_ADMIN_PASSWORD)"
  health_pw="$(get_env_val REDIS_HEALTH_PASSWORD)"
  auth_pw="$(get_env_val REDIS_AUTH_PASSWORD)"
  core_pw="$(get_env_val REDIS_CORE_PASSWORD)"
  orch_pw="$(get_env_val REDIS_ORCH_PASSWORD)"
  sia_pw="$(get_env_val REDIS_SIA_PASSWORD)"
  bank_pw="$(get_env_val REDIS_BANK_PASSWORD)"

  for var_name in REDIS_ADMIN_PASSWORD REDIS_HEALTH_PASSWORD REDIS_AUTH_PASSWORD REDIS_CORE_PASSWORD REDIS_ORCH_PASSWORD REDIS_SIA_PASSWORD REDIS_BANK_PASSWORD; do
    local val
    val="$(get_env_val "$var_name")"
    if [ -z "$val" ]; then
      echo "[!] Missing $var_name in .env"
      exit 1
    fi
  done

  cat > users.acl <<EOF
# ==============================================================================
# CT 130: Redis 7 Active ACLs (generated from .env — gitignored)
# Re-render anytime after editing .env with:
#   bash setup-redis-broker.sh --render-acl
# ==============================================================================

user default off -@all
# Minimal probe-only user used solely by the container healthcheck
user healthcheck on >${health_pw} -@all +ping +hello +auth +quit
# Break-glass admin account for local diagnostics; never configured inside application .env files
user ctf_admin on >${admin_pw} ~* &* +@all

# Each microservice is isolated to its own key/channel prefix; +eval/+evalsha/+script|* are enabled specifically
# for atomic ioredis Lua distributed locks and sliding-window rate limiters while blocking all @admin/@dangerous ops.
user auth_svc on >${auth_pw} ~auth:* &auth:* -@all +@read +@write +@keyspace +@transaction -@admin -@dangerous +eval +evalsha +script|load +script|exists +ping +hello +auth +quit +select +client|setname +client|getname +client|setinfo +client|id
user core_backend on >${core_pw} ~core:* &core:* -@all +@read +@write +@keyspace +@transaction -@admin -@dangerous +eval +evalsha +script|load +script|exists +ping +hello +auth +quit +select +client|setname +client|getname +client|setinfo +client|id
user proxmox_orch on >${orch_pw} ~orch:* &orch:* -@all +@read +@write +@keyspace +@transaction -@admin -@dangerous +eval +evalsha +script|load +script|exists +ping +hello +auth +quit +select +client|setname +client|getname +client|setinfo +client|id
user sia_svc on >${sia_pw} ~sia:* &sia:* -@all +@read +@write +@keyspace +@transaction -@admin -@dangerous +eval +evalsha +script|load +script|exists +ping +hello +auth +quit +select +client|setname +client|getname +client|setinfo +client|id
user bank_svc on >${bank_pw} ~bank:* &bank:* -@all +@read +@write +@keyspace +@transaction -@admin -@dangerous +eval +evalsha +script|load +script|exists +ping +hello +auth +quit +select +client|setname +client|getname +client|setinfo +client|id
EOF

  # Restrict users.acl to Redis container UID 999 (falls back to 644 when rendered as non-root before deployment)
  if [ "$EUID" -eq 0 ] && chown 999:0 users.acl 2>/dev/null; then
    chmod 640 users.acl
  else
    chmod 644 users.acl
  fi

  if grep -qF "CHANGE_ME" .env; then
    echo "[!] .env still contains CHANGE_ME placeholders — update .env and re-run: bash setup-redis-broker.sh --render-acl"
  else
    echo "[+] Rendered users.acl cleanly from .env."
  fi
}

if [ "${1:-}" = "--render-acl" ]; then
  render_acl_from_env
  exit 0
fi

echo "=========================================================="
echo " Setting up CT 130 (redis-broker) on Proxmox VE"
echo "=========================================================="

if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run with root privileges (sudo bash setup-redis-broker.sh)"
  exit 1
fi

# Default allowed client CTs (space-separated override via REDIS_ALLOWED_IPS):
#   CT 116 auth-service         = 192.168.200.11
#   CT 118 core-backend         = 192.168.200.13
#   CT 126 sia                  = 192.168.200.16
#   CT 127 bank                 = 192.168.200.17
#   CT 131 proxmox-orchestrator = 192.168.200.20
# Note: CT 119 (192.168.200.15) & CT 115 (192.168.200.12) are intentionally EXCLUDED.
RAW_ALLOWED_IPS="${REDIS_ALLOWED_IPS:-192.168.200.11 192.168.200.13 192.168.200.16 192.168.200.17 192.168.200.20}"
read -r -a ALLOWED_IPS <<< "$RAW_ALLOWED_IPS"

if [ "${#ALLOWED_IPS[@]}" -eq 0 ]; then
  echo "[!] REDIS_ALLOWED_IPS must contain at least one IPv4 address"
  exit 1
fi

for ip in "${ALLOWED_IPS[@]}"; do
  if ! [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    echo "[!] Invalid IPv4 address in REDIS_ALLOWED_IPS: $ip"
    exit 1
  fi
done

echo "[+] Ensuring prerequisites are installed..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y curl git ufw iptables iptables-persistent

if ! command -v docker &> /dev/null; then
  echo "[+] Installing Docker Engine..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
else
  echo "[+] Docker is already installed."
fi

# Best-effort kernel tuning recommended by Redis (ignore errors on unprivileged LXC)
if sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1; then
  echo "vm.overcommit_memory = 1" > /etc/sysctl.d/99-ctf-redis.conf 2>/dev/null || true
fi

echo "[+] Configuring UFW (allow SSH and port 6379 ONLY from authorized CTs)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH Access'
for ip in "${ALLOWED_IPS[@]}"; do
  ufw allow from "$ip" to any port 6379 proto tcp comment "Redis Broker client $ip"
done
echo "y" | ufw enable || true

echo "[+] Configuring DOCKER-USER iptables/ip6tables rules for port 6379..."
# Docker bypasses UFW INPUT chain for published ports, so enforce in DOCKER-USER.
iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for ip in "${ALLOWED_IPS[@]}"; do
  iptables -A DOCKER-USER -p tcp -s "$ip" --dport 6379 -j RETURN
done
iptables -A DOCKER-USER -p tcp --dport 6379 -j DROP
iptables -A DOCKER-USER -j RETURN

if command -v ip6tables &> /dev/null; then
  ip6tables -N DOCKER-USER 2>/dev/null || true
  ip6tables -F DOCKER-USER
  ip6tables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  ip6tables -A DOCKER-USER -p tcp --dport 6379 -j DROP
  ip6tables -A DOCKER-USER -j RETURN
fi

# Ruaj rregullat iptables/ip6tables në mënyrë persistente që të mos humbasin pas reboot-it.
echo "[+] Persisting DOCKER-USER rules across reboots..."
mkdir -p /etc/iptables
if command -v netfilter-persistent &> /dev/null; then
  netfilter-persistent save
else
  iptables-save > /etc/iptables/rules.v4
  if command -v ip6tables-save &> /dev/null; then
    ip6tables-save > /etc/iptables/rules.v6
  fi
fi

chmod 644 redis.conf
render_acl_from_env

echo "=========================================================="
echo " CT 130 (redis-broker) Setup Complete!"
echo " Allowed client IPs: ${ALLOWED_IPS[*]}"
echo " DOCKER-USER rules saved persistently (/etc/iptables/)."
echo " Next:"
echo "   1. Verify .env (no CHANGE_ME values)"
echo "   2. Start service: docker compose up -d"
echo "=========================================================="
