#!/usr/bin/env bash
# Runs the Spring Boot backend with local development defaults.
# Set SENTINEL_ADMIN_PASSWORD before the first start (min 12 characters).
# Usage: scripts/run-backend.sh
set -euo pipefail

cd "$(dirname "$0")/../backend"
export JAVA_HOME=${JAVA_HOME:-$HOME/.local/opt/jdk-21}
export PATH="$JAVA_HOME/bin:${HOME}/.local/opt/maven/bin:$PATH"

export DB_URL=${DB_URL:-jdbc:postgresql://localhost:5432/sentinelforge}
export DB_USERNAME=${DB_USERNAME:-sentinel}
export DB_PASSWORD=${DB_PASSWORD:?Set DB_PASSWORD first. See .env.example.}
export SENTINEL_ADMIN_USERNAME=${SENTINEL_ADMIN_USERNAME:-admin}
export SENTINEL_ADMIN_PASSWORD=${SENTINEL_ADMIN_PASSWORD:-}
export ML_SERVICE_URL=${ML_SERVICE_URL:-http://127.0.0.1:8001}

exec mvn -B -q spring-boot:run
