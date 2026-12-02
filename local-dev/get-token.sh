#!/bin/bash
# Prints an access token for a local test persona.
# Usage: ./get-token.sh <platform-admin|approver|operator|acl-admin|user|service>
set -euo pipefail
KC=${KC_URL:-http://localhost:8080}
persona=${1:-}

password_grant() { # realm client secret user pass
  curl -sf -X POST "$KC/realms/$1/protocol/openid-connect/token" \
    --data-urlencode grant_type=password --data-urlencode client_id="$2" \
    --data-urlencode client_secret="$3" --data-urlencode username="$4" \
    --data-urlencode password="$5" --data-urlencode scope=openid | jq -r .access_token
}

case "$persona" in
  platform-admin) password_grant platform awgment-platform-cli platform-cli-dev-secret platform-admin 'PlatformAdminDev!' ;;
  approver)       password_grant acme awgment-web awgment-web-dev-secret acme-approver 'ApproverDev!' ;;
  operator)       password_grant acme awgment-web awgment-web-dev-secret acme-operator 'OperatorDev!' ;;
  acl-admin)      password_grant acme awgment-web awgment-web-dev-secret acme-acl-admin 'AclAdminDev!' ;;
  user)           password_grant acme awgment-web awgment-web-dev-secret acme-user 'MemberDev!' ;;
  service)
    curl -sf -X POST "$KC/realms/acme/protocol/openid-connect/token" \
      --data-urlencode grant_type=client_credentials --data-urlencode client_id=awgment-service-client \
      --data-urlencode client_secret=awgment-service-dev-secret | jq -r .access_token ;;
  *) echo "usage: $0 <platform-admin|approver|operator|acl-admin|user|service>" >&2; exit 1 ;;
esac
