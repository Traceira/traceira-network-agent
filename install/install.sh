#!/bin/sh
#
# Installation script for Traceira Agent.
# Verifies the release signature, installs the binary and systemd service,
# creates a system user, and configures the agent.
#

VERSION='__VERSION__'
BASE_URL='__BASE_URL__'
RELEASE_KEY='
__RELEASE_KEY__
'

set -eu

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install or upgrade Traceira Agent.

Options:
  --version V          Version to install
  --base-url URL       Base download URL
  --agent-id ID        Agent ID
  --gateway HOST:PORT  Gateway host:port
  --allow RANGES       Allowed ranges (comma-separated); asked for when omitted
  --allow-ports PORTS  Allowed ports (comma-separated, optional)
  --proxy HOST:PORT    Proxy host:port (optional)
  --token-file PATH    Path to token file (optional)
  -h, --help           Show this help message and exit
EOF
}

agent_id=''
gateway=''
allow=''
allow_ports=''
proxy=''
token_file=''
has_allow_ports=0
has_proxy=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --base-url)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      BASE_URL="$2"
      shift 2
      ;;
    --agent-id)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      agent_id="$2"
      shift 2
      ;;
    --gateway)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      gateway="$2"
      shift 2
      ;;
    --allow)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      allow="$2"
      shift 2
      ;;
    --allow-ports)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      has_allow_ports=1
      allow_ports="$2"
      shift 2
      ;;
    --proxy)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      has_proxy=1
      proxy="$2"
      shift 2
      ;;
    --token-file)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      token_file="$2"
      shift 2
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
  printf 'traceira-agent: run as root (for example with sudo): this script installs a system service and creates a system user\n' >&2
  exit 1
fi

case "$VERSION" in
  __*)
    printf 'traceira-agent: this copy of the script is not from a release; download install.sh from a release\n' >&2
    exit 1
    ;;
esac

case "$RELEASE_KEY" in
  *__RELEASE_KEY__*)
    printf 'traceira-agent: this copy of the script is not from a release; download install.sh from a release\n' >&2
    exit 1
    ;;
esac

arch=$(uname -m)
case "$arch" in
  x86_64|amd64)
    target='x86_64-unknown-linux-musl'
    ;;
  aarch64|arm64)
    target='aarch64-unknown-linux-musl'
    ;;
  *)
    printf 'traceira-agent: unsupported architecture: %s (supported: x86_64, aarch64)\n' "$arch" >&2
    exit 1
    ;;
esac

for cmd in curl openssl sha256sum tar systemctl useradd install; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'traceira-agent: missing required command: %s\n' "$cmd" >&2
    exit 1
  fi
done

if [ -n "$agent_id" ]; then
  if [ -z "$gateway" ]; then
    usage >&2
    exit 2
  fi
  if [ -z "$allow" ]; then
    if [ -t 0 ]; then
      printf 'Allowed address ranges for this agent (comma-separated, for example 10.20.0.0/16): ' >&2
      read -r allow || true
    fi
    if [ -z "$allow" ]; then
      usage >&2
      exit 2
    fi
  fi
  new_config=1
elif [ -f /etc/traceira-agent/config.toml ]; then
  new_config=0
else
  usage >&2
  exit 2
fi

allow_toml=''
allow_ports_toml=''

if [ "$new_config" -eq 1 ]; then
  case "$agent_id" in
    *[!-a-zA-Z0-9.:/_]* | '')
      printf 'traceira-agent: invalid value for --agent-id\n' >&2
      exit 2
      ;;
  esac

  case "$gateway" in
    *[!-a-zA-Z0-9.:/_]* | '')
      printf 'traceira-agent: invalid value for --gateway\n' >&2
      exit 2
      ;;
  esac

  if [ "$has_proxy" -eq 1 ]; then
    case "$proxy" in
      *[!-a-zA-Z0-9.:/_]* | '')
        printf 'traceira-agent: invalid value for --proxy\n' >&2
        exit 2
        ;;
    esac
  fi

  case "$allow" in
    *, | ,* | *,,* | '')
      printf 'traceira-agent: invalid value for --allow\n' >&2
      exit 2
      ;;
  esac

  rest="$allow"
  while [ -n "$rest" ]; do
    case "$rest" in
      *,*)
        item="${rest%%,*}"
        rest="${rest#*,}"
        ;;
      *)
        item="$rest"
        rest=''
        ;;
    esac
    case "$item" in
      *[!-a-zA-Z0-9.:/_]*)
        printf 'traceira-agent: invalid value for --allow\n' >&2
        exit 2
        ;;
    esac
    if [ -z "$allow_toml" ]; then
      allow_toml="\"$item\""
    else
      allow_toml="$allow_toml, \"$item\""
    fi
  done

  if [ "$has_allow_ports" -eq 1 ]; then
    case "$allow_ports" in
      *, | ,* | *,,* | '')
        printf 'traceira-agent: invalid value for --allow-ports\n' >&2
        exit 2
        ;;
    esac

    rest="$allow_ports"
    while [ -n "$rest" ]; do
      case "$rest" in
        *,*)
          item="${rest%%,*}"
          rest="${rest#*,}"
          ;;
        *)
          item="$rest"
          rest=''
          ;;
      esac
      case "$item" in
        *[!-a-zA-Z0-9.:/_]*)
          printf 'traceira-agent: invalid value for --allow-ports\n' >&2
          exit 2
          ;;
      esac
      if [ -z "$allow_ports_toml" ]; then
        allow_ports_toml="\"$item\""
      else
        allow_ports_toml="$allow_ports_toml, \"$item\""
      fi
    done
  fi
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

archive="traceira-agent-$VERSION-$target.tar.gz"
url_base="$BASE_URL/v$VERSION"

# Plain HTTP only when --base-url names an http:// mirror; the signature check covers either.
case "$BASE_URL" in
  http://*) proto='=https,http' ;;
  *) proto='=https' ;;
esac

for file in "$archive" SHA256SUMS SHA256SUMS.sig; do
  url="$url_base/$file"
  if ! curl -fsSL --proto "$proto" --proto-redir =https -o "$tmp/$file" "$url"; then
    printf 'traceira-agent: download failed: %s\n' "$url" >&2
    exit 1
  fi
done

printf '%s\n' "$RELEASE_KEY" > "$tmp/release.pub"

if ! openssl base64 -d -A -in "$tmp/SHA256SUMS.sig" -out "$tmp/SHA256SUMS.der" 2>/dev/null || \
   ! openssl dgst -sha256 -verify "$tmp/release.pub" -signature "$tmp/SHA256SUMS.der" "$tmp/SHA256SUMS" >/dev/null 2>&1; then
  printf 'traceira-agent: signature check failed: SHA256SUMS is not signed by the release key\n' >&2
  exit 1
fi

if ! awk -v a="$archive" '$2 == a { print; count++ } END { if (count != 1) exit 1 }' \
     "$tmp/SHA256SUMS" > "$tmp/check.sha256" 2>/dev/null || \
   ! (cd "$tmp" && sha256sum -c check.sha256 >/dev/null 2>&1); then
  printf 'traceira-agent: checksum check failed for %s\n' "$archive" >&2
  exit 1
fi

tar -xzf "$tmp/$archive" -C "$tmp"
dir="$tmp/traceira-agent-$VERSION-$target"

if [ "$new_config" -eq 1 ]; then
  token=''
  if [ -n "$token_file" ]; then
    if [ ! -f "$token_file" ]; then
      printf 'traceira-agent: token file not found: %s\n' "$token_file" >&2
      exit 2
    fi
    read -r token < "$token_file" || true
  elif [ -t 0 ]; then
    printf 'Agent token: ' >&2
    trap 'stty echo 2>/dev/null || true; rm -rf "$tmp"' EXIT INT TERM
    stty -echo
    read -r token || true
    stty echo
    trap 'rm -rf "$tmp"' EXIT INT TERM
    printf '\n' >&2
  else
    read -r token || true
  fi

  if [ -z "$token" ]; then
    printf 'traceira-agent: no token given\n' >&2
    exit 2
  fi

  case "$token" in
    *[!-a-zA-Z0-9_]*)
      printf 'traceira-agent: the token has unexpected characters\n' >&2
      exit 2
      ;;
  esac
fi

if ! id traceira-agent >/dev/null 2>&1; then
  nologin='/sbin/nologin'
  if [ -e /usr/sbin/nologin ]; then
    nologin='/usr/sbin/nologin'
  fi
  useradd --system --no-create-home --home-dir /nonexistent --shell "$nologin" traceira-agent
fi

systemctl stop traceira-agent 2>/dev/null || true

install -m 0755 -o root -g root "$dir/traceira-agent" /usr/local/bin/traceira-agent
install -d -m 0750 -o root -g traceira-agent /etc/traceira-agent

if [ "$new_config" -eq 1 ]; then
  (
    umask 027
    printf '%s\n' "$token" > /etc/traceira-agent/token
  )
  chown root:traceira-agent /etc/traceira-agent/token
  chmod 0640 /etc/traceira-agent/token

  (
    umask 027
    {
      printf '# Written by install.sh.\n'
      printf 'gateway = "%s"\n' "$gateway"
      printf 'agent_id = "%s"\n' "$agent_id"
      printf 'token_file = "/etc/traceira-agent/token"\n'
      printf 'allow = [%s]\n' "$allow_toml"
      if [ "$has_allow_ports" -eq 1 ]; then
        printf 'allow_ports = [%s]\n' "$allow_ports_toml"
      fi
      if [ "$has_proxy" -eq 1 ]; then
        printf 'proxy = "%s"\n' "$proxy"
      fi
    } > /etc/traceira-agent/config.toml
  )
  chown root:traceira-agent /etc/traceira-agent/config.toml
  chmod 0640 /etc/traceira-agent/config.toml
fi

install -m 0644 -o root -g root "$dir/traceira-agent.service" /etc/systemd/system/traceira-agent.service
systemctl daemon-reload
systemctl enable traceira-agent
systemctl restart traceira-agent

check_status=0
if command -v runuser >/dev/null 2>&1; then
  runuser -u traceira-agent -- /usr/local/bin/traceira-agent check || check_status=$?
else
  /usr/local/bin/traceira-agent check || check_status=$?
fi

printf 'traceira-agent: installed Traceira Agent %s; service traceira-agent is enabled and started\n' "$VERSION" >&2
if [ "$check_status" -eq 0 ]; then
  printf 'traceira-agent: check: ok\n' >&2
else
  printf 'traceira-agent: check failed; the service keeps retrying\n' >&2
fi

exit "$check_status"
