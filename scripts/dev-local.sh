#!/usr/bin/env bash
# Starts local PostgreSQL and Redis without Docker (for this machine).
# Usage: scripts/dev-local.sh
set -euo pipefail

PGBIN=${PGBIN:-/usr/lib/postgresql/18/bin}
PGDATA=${PGDATA:-$HOME/.local/var/pgdata}
LOGDIR=${LOGDIR:-$HOME/.local/logs}
mkdir -p "$LOGDIR"

if ! pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
  echo "Starting PostgreSQL..."
  "$PGBIN/pg_ctl" -D "$PGDATA" -l "$LOGDIR/postgres.log" start
else
  echo "PostgreSQL is already running."
fi

if ! redis-cli ping >/dev/null 2>&1; then
  echo "Starting Redis..."
  redis-server --daemonize yes --bind 127.0.0.1 --port 6379 --dir "$HOME/.local/var" --logfile "$LOGDIR/redis.log"
else
  echo "Redis is already running."
fi

pg_isready -h 127.0.0.1 -p 5432
redis-cli ping
