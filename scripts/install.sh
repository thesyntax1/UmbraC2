#!/usr/bin/env bash
# One-command install of the UmbraC2 team server on a Linux host:
# build the binary, place the configuration and the secrets, install
# the systemd unit.  Everything docs/OPERATIONS.md section 1 does by
# hand, with the same file layout and the same modes.
#
#   sudo ./scripts/install.sh                 # operators: operator
#   sudo ./scripts/install.sh alice bob       # operators: alice, bob
#   sudo ./scripts/install.sh --no-service    # files only, no systemd
#
# Secrets are generated fresh and written to /etc/umbra (0600,
# root-owned): agent.psk for the implants, server.env for the
# operator tokens.  Existing secrets are kept — re-running the
# installer never rotates a fleet's keys underneath it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
ETC_DIR="${ETC_DIR:-/etc/umbra}"
SERVICE=1
OPERATORS=()

for arg in "$@"; do
  case "$arg" in
    --no-service) SERVICE=0 ;;
    -h|--help) sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^#; s/^# //'; exit 0 ;;
    *) OPERATORS+=("$arg") ;;
  esac
done
if [[ ${#OPERATORS[@]} -eq 0 ]]; then OPERATORS=(operator); fi

die() { echo "install: $*" >&2; exit 1; }

command -v go >/dev/null || die "go is required to build the server (https://go.dev/dl/)"
[[ "$(uname -s)" == "Linux" ]] || die "this installer targets Linux; for a container see deploy/compose.yml"
[[ $EUID -eq 0 ]] || die "root is required (writes $ETC_DIR and $BIN_DIR); try sudo"

rand_hex() { python3 -c 'import os;print(os.urandom(32).hex())'; }

echo "==> building umbra-server from $ROOT"
( cd "$ROOT/server" && go build -trimpath -o "$BIN_DIR/.umbra-server.new" ./cmd/umbra-server )
install -m 0755 "$BIN_DIR/.umbra-server.new" "$BIN_DIR/umbra-server"
rm -f "$BIN_DIR/.umbra-server.new"
"$BIN_DIR/umbra-server" -version

echo "==> configuration and secrets in $ETC_DIR"
install -d -m 0700 "$ETC_DIR"
if [[ ! -e "$ETC_DIR/server.json" ]]; then
  install -m 0600 "$ROOT/deploy/server.prod.json" "$ETC_DIR/server.json"
  echo "    server.json from deploy/server.prod.json (edit listen addresses there)"
fi
if [[ ! -e "$ETC_DIR/agent.psk" ]]; then
  rand_hex > "$ETC_DIR/agent.psk"
  chmod 0600 "$ETC_DIR/agent.psk"
  echo "    agent.psk generated (implant builds take this at compile time)"
fi
{
  printf 'UMBRA_OPERATOR_TOKENS='
  first=1
  for op in "${OPERATORS[@]}"; do
    [[ $first -eq 1 ]] || printf ','
    first=0
    printf '%s:%s' "$op" "$(rand_hex)"
  done
  printf '\n'
} > "$ETC_DIR/server.env.new"
# Operator tokens are regenerated each install run (a reinstall is a
# deliberate act); the agent PSK above is not.
install -m 0600 "$ETC_DIR/server.env.new" "$ETC_DIR/server.env"
rm -f "$ETC_DIR/server.env.new"
echo "    operator tokens for: ${OPERATORS[*]} (in server.env, 0600)"

if [[ $SERVICE -eq 1 ]]; then
  echo "==> systemd unit"
  install -m 0644 "$ROOT/deploy/umbra-server.service" /etc/systemd/system/umbra-server.service
  systemctl daemon-reload
  systemctl enable --now umbra-server
  systemctl --no-pager --lines=5 status umbra-server || true
else
  echo "==> --no-service: run by hand with"
  echo "    UMBRA_AGENT_PSK=\$(cat $ETC_DIR/agent.psk) $BIN_DIR/umbra-server -config $ETC_DIR/server.json"
fi

cat <<NEXT

Installed. Next steps:
  * read the operator tokens:  sudo cat $ETC_DIR/server.env
  * build an implant with the agent PSK:
      UMBRA_SERVER=<this-host>:4001 UMBRA_PSK=\$(cat $ETC_DIR/agent.psk) ./scripts/build-beacon.sh
  * back the data set up (keys stay out of it):
      $BIN_DIR/umbra-server -config $ETC_DIR/server.json -backup /var/backups/umbra
NEXT
