#!/bin/sh
#
# Uninstallation script for Traceira Agent.
# Disables and removes the systemd service, removes the binary,
# deletes the service user, and optionally purges configuration.
#

set -eu

usage() {
  cat <<'EOF'
Usage: uninstall.sh [OPTIONS]

Uninstall Traceira Agent.

Options:
  --purge       Remove configuration in /etc/traceira-agent
  -h, --help    Show this help message and exit
EOF
}

purge=0

while [ $# -gt 0 ]; do
  case "$1" in
    --purge)
      purge=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  printf 'traceira-agent: run as root (for example with sudo): this script uninstalls a system service and deletes a system user\n' >&2
  exit 1
fi

systemctl disable --now traceira-agent 2>/dev/null || true

rm -f /etc/systemd/system/traceira-agent.service
printf 'traceira-agent: removed /etc/systemd/system/traceira-agent.service\n' >&2

systemctl daemon-reload

rm -f /usr/local/bin/traceira-agent
printf 'traceira-agent: removed /usr/local/bin/traceira-agent\n' >&2

if id traceira-agent >/dev/null 2>&1; then
  userdel traceira-agent
  printf 'traceira-agent: removed user traceira-agent\n' >&2
fi

if [ "$purge" -eq 1 ]; then
  rm -rf /etc/traceira-agent
  printf 'traceira-agent: removed /etc/traceira-agent\n' >&2
else
  printf 'traceira-agent: kept the configuration in /etc/traceira-agent (use --purge to remove it)\n' >&2
fi

exit 0
