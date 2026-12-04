#!/usr/bin/env bash
# Mutation gate for the cross-tenant suite: deliberately BREAK tenant isolation in the production code and require
# CrossTenantIsolationIT to FAIL. If the suite stays green with isolation broken, the suite is too weak to trust.
# Source files are always restored (also on Ctrl-C / error). Run from the repository root.
set -uo pipefail

MAIN=src/main/java/com/techsophy/tsf/account
# name | file | exact text to replace | replacement
MUTATIONS=(
  "route-every-tenant-to-acme|$MAIN/multitenancy/SchemaMultiTenantConnectionProvider.java|stmt.execute(\"SET search_path TO \" + validatedSchema);|stmt.execute(\"SET search_path TO tenant_acme\");"
  "ignore-tenant-context|$MAIN/multitenancy/TenantContext.java|CURRENT_TENANT.set(tenantId);|CURRENT_TENANT.set(\"acme\");"
)

BACKUP_DIR="$(mktemp -d)"
LOG_DIR="${RUNNER_TEMP:-$BACKUP_DIR}"
restore() {
  for entry in "${MUTATIONS[@]}"; do
    IFS='|' read -r _ file _ _ <<<"$entry"
    [ -f "$BACKUP_DIR/$(echo "$file" | tr / _)" ] && cp "$BACKUP_DIR/$(echo "$file" | tr / _)" "$file"
  done
  rm -rf "$BACKUP_DIR"
}
trap restore EXIT INT TERM

# Optional arguments select mutations by name (CI runs one mutation per parallel job); default is all of them.
SELECTED=" $* "
survivors=0
ran=0
for entry in "${MUTATIONS[@]}"; do
  IFS='|' read -r name file old new <<<"$entry"
  if [ $# -gt 0 ] && [[ "$SELECTED" != *" $name "* ]]; then continue; fi
  ran=$((ran + 1))
  cp "$file" "$BACKUP_DIR/$(echo "$file" | tr / _)"
  python3 - "$file" "$old" "$new" <<'PY' || { echo "::error::mutation '$name' could not be applied (code moved?)"; exit 2; }
import sys
path, old, new = sys.argv[1:4]
src = open(path).read()
if src.count(old) != 1:
    sys.exit(1)
open(path, "w").write(src.replace(old, new))
PY
  echo "=== mutation: $name ==="
  if ./gradlew integrationTest --tests '*CrossTenantIsolationIT' --console=plain -q >"$LOG_DIR/mutation-$name.log" 2>&1; then
    echo "::error::SURVIVED: '$name' broke tenant isolation but CrossTenantIsolationIT still passed"
    survivors=$((survivors + 1))
  else
    echo "killed: '$name' (suite failed as required)"
  fi
  cp "$BACKUP_DIR/$(echo "$file" | tr / _)" "$file"
done

[ "$ran" -gt 0 ] || { echo "::error::no mutation matched: $*"; exit 2; }
[ "$survivors" -eq 0 ] || { echo "$survivors mutation(s) survived"; exit 1; }
echo "All isolation mutations were detected."
