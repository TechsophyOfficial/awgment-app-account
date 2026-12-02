#!/bin/bash
# Links the blueprint Keycloak personas (acme realm) to ACTIVE tp_user rows in tenant_acme,
# the same way the PR's integration tests do (seedActiveUser). Safe to re-run.
# Without this, the gatekeeper correctly returns 403 ACCESS_PENDING_APPROVAL for them.
set -euo pipefail
KC=${KC_URL:-http://localhost:8080}
ADMIN_TOKEN=$(curl -sf -X POST "$KC/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=admin \
  --data-urlencode password=admin_local_dev_password | jq -r .access_token)

id=900000000000000001
for u in acme-approver acme-operator acme-acl-admin acme-user; do
  sub=$(curl -sf -H "Authorization: Bearer $ADMIN_TOKEN" \
    "$KC/admin/realms/acme/users?username=$u&exact=true" | jq -r '.[0].id')
  docker exec -i awgment-postgres psql -q -U awgment -d awgment_account -v ON_ERROR_STOP=1 <<SQL
INSERT INTO tenant_acme.tp_user
  (id, keycloak_sub, user_name, email_id, first_name, last_name, identity_source,
   provisioning_mode, status, sync_version, synced_version, sync_status, created_by, updated_by)
VALUES ($id, '$sub', '$u', '$u@acme.invalid', '$u', 'Persona', 'KEYCLOAK_LOCAL',
   'DIRECT_OPERATOR', 'ACTIVE', 1, 1, 'SYNCED', 'seed', 'seed')
ON CONFLICT (id) DO NOTHING;
SQL
  echo "seeded $u -> tp_user.id=$id (sub=$sub)"
  id=$((id + 1))
done
