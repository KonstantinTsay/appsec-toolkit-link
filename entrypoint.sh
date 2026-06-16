#!/bin/sh
# AppSec Web Toolkit entrypoint.
# Bind-mounted volumes (./results, ./uploads) arrive owned by the host user
# (typically root) and shadow the ownership set at build time. We run as root
# only long enough to make the runtime dirs writable, then drop privileges to
# the unprivileged `appsec` user for the actual application process.
set -e

RESULTS_DIR="${RESULTS_DIR:-/app/results}"
UPLOADS_DIR="${UPLOADS_DIR:-/app/uploads}"

mkdir -p "$RESULTS_DIR" "$UPLOADS_DIR"

# Only chown if we are root (i.e. privileges were not already dropped via
# `user:` in compose). Ignore failures on read-only or already-correct mounts.
if [ "$(id -u)" = "0" ]; then
    chown -R appsec:appsec "$RESULTS_DIR" "$UPLOADS_DIR" 2>/dev/null || true
    exec gosu appsec "$@"
fi

# Already running as a non-root user (compose `user:` override) — just exec.
exec "$@"
