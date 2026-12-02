#!/bin/bash
# Re-checks the v2 security review findings against the LOCAL stack only (README > Security Hardening).
# Prereqs: docker compose up -d, ./run-app.sh running, tenant acme provisioned, ./seed-personas.sh done.
# Safe to re-run (uses unique names per run). Prints FIXED / STILL VULNERABLE per finding.
set -uo pipefail
cd "$(dirname "$0")"
B=localhost:8081/accounts/v2; KC=http://localhost:8080; RUN=$(date +%s)
adm() { curl -sf -X POST "$KC/realms/master/protocol/openid-connect/token" -d grant_type=password \
  -d client_id=admin-cli -d username=admin --data-urlencode password=admin_local_dev_password | jq -r .access_token; }
AT=$(adm); OP=$(./get-token.sh operator); AP=$(./get-token.sh approver)
H=(-H "Content-Type: application/json")
verdict() { if [ "$1" = yes ]; then echo "   => STILL VULNERABLE"; else echo "   => FIXED (rejected)"; fi; echo; }
decode() { cut -d. -f2 | tr '_-' '/+' | awk '{l=length($0)%4; if(l==2)print $0"=="; else if(l==3)print $0"="; else print}' | base64 -d 2>/dev/null; }
kc_create_user() { # username password
  curl -s -o /dev/null -X POST "$KC/admin/realms/acme/users" -H "Authorization: Bearer $AT" "${H[@]}" \
    -d "{\"username\":\"$1\",\"enabled\":true,\"email\":\"$1@attacker.test\",\"emailVerified\":true,\"firstName\":\"A\",\"lastName\":\"B\",\"credentials\":[{\"type\":\"password\",\"value\":\"$2\",\"temporary\":false}]}"
  curl -s -H "Authorization: Bearer $AT" "$KC/admin/realms/acme/users?username=$1&exact=true" | jq -r '.[0].id'; }
login() { curl -s -X POST "$KC/realms/acme/protocol/openid-connect/token" -d grant_type=password \
  -d client_id=awgment-web -d client_secret=awgment-web-dev-secret -d username="$1" --data-urlencode password="$2" | jq -r .access_token; }

echo "## HIGH-1: local user creation adopts a pre-existing Keycloak account with the same username"
V="victim$RUN"; ATTACKER_SUB=$(kc_create_user "$V" 'AttackerPass1!')
echo "   attacker pre-registered '$V' in Keycloak (sub=$ATTACKER_SUB) with their own password"
curl -s -X POST $B/users -H "Authorization: Bearer $OP" "${H[@]}" \
  -d "{\"userName\":\"$V\",\"emailId\":\"$V@acme.test\",\"firstName\":\"Real\",\"lastName\":\"Employee\",\"roles\":[\"viewer\"]}" >/dev/null
for i in $(seq 1 15); do s=$(curl -s "$B/users?q=$V" -H "Authorization: Bearer $OP" | jq -r '.content[0].syncStatus'); [ "$s" = SYNCED ] && break; sleep 1; done
BOUND=$(docker exec awgment-postgres psql -tA -U awgment -d awgment_account -c "select keycloak_sub from tenant_acme.tp_user where user_name='$V'")
CLAIMS=$(login "$V" 'AttackerPass1!' | decode)
echo "   tp_user.keycloak_sub=$BOUND"
echo "   attacker login claims: $(echo "$CLAIMS" | jq -c '{email,email_verified,awgment_status,app_roles:.resource_access["awgment-app-client"].roles}')"
[ "$BOUND" = "$ATTACKER_SUB" ] && [ "$(echo "$CLAIMS" | jq -r .awgment_status)" = ACTIVE ] && verdict yes || verdict no

echo "## MEDIUM-1: token minted for an unrelated client in the realm is accepted"
curl -s -o /dev/null -X POST "$KC/admin/realms/acme/clients" -H "Authorization: Bearer $AT" "${H[@]}" \
  -d "{\"clientId\":\"random-app-$RUN\",\"publicClient\":true,\"directAccessGrantsEnabled\":true}"
RT=$(curl -s -X POST "$KC/realms/acme/protocol/openid-connect/token" -d grant_type=password -d client_id="random-app-$RUN" \
  -d username=acme-operator --data-urlencode 'password=OperatorDev!' | jq -r .access_token)
echo "   token azp=$(echo "$RT" | decode | jq -r .azp) aud=$(echo "$RT" | decode | jq -c .aud)"
CODE=$(curl -s -o /dev/null -w '%{http_code}' $B/users -H "Authorization: Bearer $RT"); echo "   GET /users with it -> $CODE"
[ "$CODE" = 200 ] && verdict yes || verdict no

echo "## MEDIUM-2: trusted IdP can be registered without an external tenant pin"
# uses the real Keycloak IdP 'entra-acme' (alias must exist in the realm), then deletes the pin again
R=$(curl -s -X POST $B/trusted-idps -H "Authorization: Bearer $AP" "${H[@]}" -d '{"idpAlias":"entra-acme"}' | sed -E 's/"id":([0-9]+)/"id":"\1"/')
echo "   response: $(echo "$R" | jq -c '{idpAlias,externalTenantId,status,errorCode,detail}')"
[ "$(echo "$R" | jq -r .idpAlias)" = "entra-acme" ] && [ "$(echo "$R" | jq -r .externalTenantId)" = null ] && FOUND=yes || FOUND=no
IDP_ID=$(echo "$R" | jq -r '.id // empty'); [ -n "$IDP_ID" ] && curl -s -o /dev/null -X DELETE $B/trusted-idps/$IDP_ID -H "Authorization: Bearer $AP" && echo "   (cleanup: unpinned IdP deleted)"
verdict $FOUND

echo "## MEDIUM-3: operator holding ONLY awgment-account-delete disables a stronger Tier-2 peer"
W="weakop$RUN"; WSUB=$(kc_create_user "$W" 'WeakOpPass1!')
CUUID=$(curl -s -H "Authorization: Bearer $AT" "$KC/admin/realms/acme/clients?clientId=awgment-account" | jq -r '.[0].id')
ROLE=$(curl -s -H "Authorization: Bearer $AT" "$KC/admin/realms/acme/clients/$CUUID/roles/awgment-account-delete")
curl -s -o /dev/null -X POST "$KC/admin/realms/acme/users/$WSUB/role-mappings/clients/$CUUID" -H "Authorization: Bearer $AT" "${H[@]}" -d "[$ROLE]"
docker exec awgment-postgres psql -q -U awgment -d awgment_account -c "insert into tenant_acme.tp_user (id,keycloak_sub,user_name,email_id,identity_source,provisioning_mode,status,sync_version,synced_version,sync_status) values (9100$RUN,'$WSUB','$W','$W@acme.invalid','KEYCLOAK_LOCAL','DIRECT_OPERATOR','ACTIVE',1,1,'SYNCED')"
WT=$(login "$W" 'WeakOpPass1!')
TARGET=900000000000000003   # acme-acl-admin (awgment-acl-* roles)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE $B/users/$TARGET -H "Authorization: Bearer $WT")
echo "   weak operator DELETE acl-admin -> $CODE"
[ "$CODE" = 204 ] || [ "$CODE" = 202 ] && FOUND=yes || FOUND=no
curl -s -o /dev/null -X POST $B/users/$TARGET/reactivate -H "Authorization: Bearer $AP"; echo "   (acl-admin reactivated by approver)"
verdict $FOUND

echo "## MEDIUM-4: operator edits their OWN department/attributes via PUT /users/{id}"
ME=$(curl -s $B/users/me -H "Authorization: Bearer $OP" | sed -E 's/"id":([0-9]+)/"id":"\1"/')
MYID=$(echo "$ME" | jq -r .id); VER=$(echo "$ME" | jq -r .version)
R=$(curl -s -X PUT $B/users/$MYID -H "Authorization: Bearer $OP" "${H[@]}" -d "{\"department\":\"Finance-$RUN\",\"attributes\":{\"clearance\":\"top\"},\"version\":$VER}")
echo "   response: $(echo "$R" | jq -c '{department,attributes,status,errorCode}')"
[ "$(echo "$R" | jq -r .department)" = "Finance-$RUN" ] && verdict yes || verdict no

echo "## LOW-1: normal tenant user can read /actuator/prometheus incl. tenant tags"
UT=$(./get-token.sh user)
CODE=$(curl -s -o /tmp/prom.$$ -w '%{http_code}' localhost:8081/actuator/prometheus -H "Authorization: Bearer $UT")
echo "   -> $CODE, tenant-tagged series: $(grep -c 'tenant=' /tmp/prom.$$ 2>/dev/null)"; rm -f /tmp/prom.$$
[ "$CODE" = 200 ] && verdict yes || verdict no

echo "## NEW: 64-bit IDs serialized as JSON numbers (unsafe for JavaScript > 2^53)"
RAW=$(curl -s "$B/users?size=50" -H "Authorization: Bearer $OP" | grep -oE '"id":[0-9]{17,}' | head -1)
echo "   raw: $RAW   (JS Number.MAX_SAFE_INTEGER = 9007199254740991)"
[ -n "$RAW" ] && verdict yes || verdict no

echo "## Sanity (should all be REJECTED)"
P=$(./get-token.sh platform-admin)
echo "   tenant token -> POST /tenants : $(curl -s -X POST $B/tenants -H "Authorization: Bearer $OP" "${H[@]}" -d '{"tenantId":"zzz","displayName":"x"}' | jq -r .errorCode)"
echo "   platform token -> /users      : $(curl -s $B/users -H "Authorization: Bearer $P" | jq -r .errorCode)"
SIG=${OP##*.}; M=$((${#SIG}/2)); [ "${SIG:$M:1}" = A ] && X=B || X=A
echo "   tampered signature            : $(curl -s -o /dev/null -w '%{http_code}' $B/users/me -H "Authorization: Bearer ${OP%.*}.${SIG:0:$M}$X${SIG:$((M+1))}")"
TP=$(echo "$OP" | decode | jq -c '.resource_access["awgment-account"].roles=["awgment-platform-admin"]' | base64 -w0 | tr '/+' '_-' | tr -d '=')
echo "   forged roles in payload       : $(curl -s -o /dev/null -w '%{http_code}' $B/users/me -H "Authorization: Bearer $(echo $OP | cut -d. -f1).$TP.$SIG")"
echo "   operator assigns admin role   : $(curl -s -X POST $B/users -H "Authorization: Bearer $OP" "${H[@]}" -d "{\"userName\":\"esc$RUN\",\"emailId\":\"esc$RUN@acme.test\",\"roles\":[\"awgment-account-admin\"]}" | jq -r .errorCode)"
echo "   user sends status in /users/me: $(curl -s -X PUT $B/users/me -H "Authorization: Bearer $UT" "${H[@]}" -d '{"status":"ACTIVE"}' | jq -r .errorCode)"
