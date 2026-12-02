#!/bin/bash
# Runs awgment-app-account (this repository) on http://localhost:8081 against the local stack.
# Builds the jar once if missing, then runs a copy of it (so Gradle test runs in the worktree don't clash).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WT="$HERE/.."
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
JAR="$WT/build/libs/awgment-app-account-2.0.0-SNAPSHOT.jar"
if [ ! -f "$JAR" ] || [ "${REBUILD:-0}" = 1 ]; then
  (cd "$WT" && ./gradlew bootJar --no-daemon --console=plain)
fi
cp "$JAR" "$HERE/app.jar"

export SPRING_PROFILES_ACTIVE=local
export SERVER_PORT=8081
export AWGMENT_DB_URL=jdbc:postgresql://localhost:5433/awgment_account
export AWGMENT_DB_USERNAME=awgment
export AWGMENT_DB_PASSWORD=awgment_local_dev_password
export AWGMENT_KEYCLOAK_URL=http://localhost:8080
export AWGMENT_KEYCLOAK_ADMIN_URL=http://localhost:8080
export AWGMENT_KEYCLOAK_ADMIN_REALM=master
export AWGMENT_KEYCLOAK_ADMIN_CLIENT_ID=admin-cli
export AWGMENT_KEYCLOAK_ADMIN_USERNAME=admin
export AWGMENT_KEYCLOAK_ADMIN_PASSWORD=admin_local_dev_password
export AWGMENT_OPENAPI_ENABLED=true
export AWGMENT_OUTBOX_ACTION_EMAIL_DELIVERY_ENABLED=true
exec "$JAVA_HOME/bin/java" -jar "$HERE/app.jar"
