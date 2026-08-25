#!/bin/sh
set -e
case "${ROLE:-hyo}" in
  backend)   exec hyo-fast-upstream "0.0.0.0:${BACKEND_PORT:-9003}" "${HOSTNAME:-b}" ;;
  hyo)       exec hyo /etc/hyo/config.toml ;;
  hyo-host)  exec hyo /etc/hyo/config-host.toml ;;
  hyo-uring) exec hyo-uring /etc/hyo/config.toml ;;
  *) echo "unknown ROLE=$ROLE" >&2; exit 1 ;;
esac
