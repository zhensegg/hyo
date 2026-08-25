#!/bin/sh
set -e
CONFIG="${CONFIG:-/etc/hyo/config.toml}"
case "${ROLE:-proxy}" in
  backend) exec hyo-fast-upstream "0.0.0.0:${BACKEND_PORT:-9003}" "${HOSTNAME:-b}" ;;
  proxy)   exec hyo "$CONFIG" ;;
  *) echo "unknown ROLE=$ROLE" >&2; exit 1 ;;
esac
