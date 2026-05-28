#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKER_DIR="$ROOT/CloudflareWorker"
WORKER_NAME="${WORKER_NAME:-vibecodegits-relay}"

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

: "${VPS_TUNNEL_URL:?Set VPS_TUNNEL_URL to your HTTPS tunnel endpoint.}"
: "${WORKER_AUTH:?Set WORKER_AUTH to a strong shared relay secret.}"

if [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  export CLOUDFLARE_API_TOKEN
fi
if [[ -n "${CLOUDFLARE_ACCOUNT_ID:-}" ]]; then
  export CLOUDFLARE_ACCOUNT_ID
fi

cd "$WORKER_DIR"

if [[ -n "${CLOUDFLARE_ROUTE_PATTERN:-}" ]]; then
  npx --yes wrangler@latest deploy --name "$WORKER_NAME" --route "$CLOUDFLARE_ROUTE_PATTERN"
else
  npx --yes wrangler@latest deploy --name "$WORKER_NAME"
fi

printf '%s' "$VPS_TUNNEL_URL" | npx --yes wrangler@latest secret put VPS_TUNNEL_URL --name "$WORKER_NAME"
printf '%s' "$WORKER_AUTH" | npx --yes wrangler@latest secret put WORKER_AUTH --name "$WORKER_NAME"

echo "Cloudflare Worker deployed: $WORKER_NAME"
