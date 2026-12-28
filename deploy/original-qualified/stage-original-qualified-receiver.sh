#!/usr/bin/env bash
# One-time disabled staging on the existing Oracle VM only. Never enables or invokes the signer.
set -Eeuo pipefail
umask 077
[[ "${1:-}" == --stage-only && $# == 2 ]] || { echo 'Usage: --stage-only <reviewed-bundle-directory>'; exit 2; }
[[ "${EUID}" == 0 && "$(hostname -s)" == my-free-server ]] || { echo 'STOP: existing authenticated Oracle VM root required'; exit 1; }
bundle="$(realpath -e -- "$2")"
[[ -d "$bundle" && ! -L "$2" ]] || { echo 'STOP: reviewed bundle directory required'; exit 1; }
for n in agent_original_qualified.py qualified_trust.py qualified_commit.py release_guard.py; do
  [[ -f "$bundle/$n" && ! -L "$bundle/$n" ]] || { echo "STOP: reviewed member missing: $n"; exit 1; }
done
(cd "$bundle"; sha256sum -c <<'PINS'
d50c1700ebdea2ed86ec2e53f1824a1d708d18d02f5deae79710768eb4b619ac  agent_original_qualified.py
3a164f6c8f1b0c97fd066dcd74d9da41120240e5f422195bead5a2c69237f009  qualified_trust.py
ce8a04eafaf7e99dc0fe9011b9d1b24b91dd3d993a430a210fc60295caf4ce50  qualified_commit.py
6133b498b1ec5e2aa9da8addb9a608a1b8c92d0dcb991a64309b6149de7c55f2  release_guard.py
PINS
)
stable=/var/www/xbox-hub-updates/stable
head="$stable/manifest.json"
package="$stable/XboxHub-0.1.13-win-x64.zip"
[[ -d "$stable" && ! -L "$stable" && -f "$head" && ! -L "$head" && -f "$package" && ! -L "$package" ]] || { echo 'STOP: existing exact stable root missing'; exit 1; }
[[ "$(sha256sum "$head"|cut -d' ' -f1)" == e817007ce29b2d349b5b089cfc07683bffc5f51da346db8bfac3d0616d4dbc51 ]] || { echo 'STOP: existing authenticated R2 stable head changed'; exit 1; }
[[ "$(sha256sum "$package"|cut -d' ' -f1)" == 084412c648162095a75aac1a6a6ca4b77d7c4d8925fbd25c15e3b843464b6265 ]] || { echo 'STOP: exact existing R2 package changed'; exit 1; }
for unit in xboxhub-release-worker.service xboxhub-release-worker.timer xboxhub-release-agent.service xboxhub-release-agent.timer; do
  output="$(systemctl show "$unit" --property=LoadState,ActiveState,UnitFileState)"
  grep -qx 'ActiveState=inactive' <<<"$output" || { echo "STOP: legacy publisher active: $unit"; exit 1; }
  grep -Eq '^(LoadState=not-found|UnitFileState=(disabled|masked))$' <<<"$output" || { echo "STOP: legacy publisher not safely disabled: $unit"; exit 1; }
done
# Reuse exactly one existing verified service account/configuration/venv without copying its secrets, modifying permissions, or creating any account.
old_agent=/etc/xboxhub-release-agent.env
old_worker=/etc/xboxhub-release-worker.env
if [[ -f "$old_agent" && ! -L "$old_agent" && ! -e "$old_worker" ]]; then
  envfile="$old_agent"; service_user=xboxhub-release; service_group=xboxhub-updates; python=/opt/xboxhub-release-agent/venv/bin/python
elif [[ -f "$old_worker" && ! -L "$old_worker" && ! -e "$old_agent" ]]; then
  envfile="$old_worker"; service_user=opc; service_group=nginx; python=/opt/xboxhub-release-worker/venv/bin/python
else
  echo 'STOP: exactly one pre-existing eligible Vault service configuration is required; no guessing or creation'
  exit 1
fi
[[ "$(stat -c %u "$envfile")" == 0 ]] || { echo 'STOP: existing Vault configuration not root-owned'; exit 1; }
[[ "$(stat -c %a "$envfile")" =~ ^(600|640)$ ]] || { echo 'STOP: existing Vault config must be restricted'; exit 1; }
getent passwd "$service_user" >/dev/null && getent group "$service_group" >/dev/null || { echo 'STOP: existing dedicated service identity missing'; exit 1; }
[[ -x "$python" ]] || { echo 'STOP: existing pinned runtime missing'; exit 1; }
runuser -u "$service_user" -g "$service_group" -- test -w "$stable" || { echo 'STOP: existing identity lacks stable-root write access; no permissions changed'; exit 1; }
runuser -u "$service_user" -g "$service_group" -- "$python" -I -c 'import cryptography,oci; print("EXISTING_VAULT_RUNTIME_IMPORT_PASS")'
app=/opt/xboxhub-original-qualified
state=/var/lib/xboxhub-original-qualified
conf=/etc/xboxhub-original-qualified.env
service=/etc/systemd/system/xboxhub-original-qualified.service
timer=/etc/systemd/system/xboxhub-original-qualified.timer
for p in "$app" "$state" "$conf" "$service" "$timer"; do
  [[ ! -e "$p" && ! -L "$p" ]] || { echo 'STOP: staging destination already exists; no overwrite'; exit 1; }
done
install -d -o root -g root -m 0755 "$app"
install -d -o "$service_user" -g "$service_group" -m 0700 "$state"
for n in agent_original_qualified.py qualified_trust.py qualified_commit.py release_guard.py; do
  install -o root -g root -m 0644 "$bundle/$n" "$app/$n"
done
cat >"$conf" <<'ENV'
# Disabled by default; owner-reviewed workflow ID/blob enrollment is required before activation.
XBOXHUB_RELEASE_AUTO_PUBLISH_ENABLED=false
XBOXHUB_STABLE_DIR=/var/www/xbox-hub-updates/stable
XBOXHUB_STATE_FILE=/var/lib/xboxhub-original-qualified/state.json
XBOXHUB_QUALIFIED_WORKFLOW_ID=
XBOXHUB_QUALIFIED_WORKFLOW_BLOB_SHA=
ENV
chmod 0600 "$conf"
cat >"$service" <<UNIT
[Unit]
Description=Qualified original Xbox Hub release receiver
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=oneshot
User=$service_user
Group=$service_group
WorkingDirectory=$app
EnvironmentFile=$envfile
EnvironmentFile=$conf
ExecStart=$python $app/agent_original_qualified.py
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
ReadWritePaths=$stable $state
UNIT
chmod 0644 "$service"
cat >"$timer" <<'UNIT'
[Unit]
Description=Poll only protected qualified Xbox source release intent
[Timer]
OnBootSec=2min
OnUnitActiveSec=10min
RandomizedDelaySec=45s
Persistent=true
Unit=xboxhub-original-qualified.service
[Install]
WantedBy=timers.target
UNIT
chmod 0644 "$timer"
systemd-analyze verify "$service" "$timer"
systemctl daemon-reload
[[ "$(systemctl is-enabled xboxhub-original-qualified.timer 2>/dev/null || true)" == disabled ]]
[[ "$(systemctl is-active xboxhub-original-qualified.timer 2>/dev/null || true)" == inactive ]]
echo 'XBOX_ORIGINAL_QUALIFIED_RECEIVER_STAGED_DISABLED_NO_SIGN_NO_PUBLISH'
