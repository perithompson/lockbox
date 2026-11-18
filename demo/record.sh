#!/bin/bash
# Re-records demo/demo.gif. Needs: go, git, asciinema, agg.
# Everything runs in a throwaway HOME with fake secrets and a stand-in `op`;
# it never touches your real ~/.lockbox, policy or 1Password.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
SANDBOX="$(mktemp -d /tmp/lbdemo.XXXX)"   # short path: unix sockets are length-limited
export HOME="$SANDBOX/home" TERM=xterm-256color
mkdir -p "$HOME/bin" "$HOME/code/acme-api" "$HOME/code/other" "$HOME/.config/lockbox" "$HOME/.lockbox"
chmod 700 "$HOME/.lockbox"
trap 'kill "${BROKER:-0}" 2>/dev/null || true; rm -rf "$SANDBOX"' EXIT

(cd "$REPO" && go build -o "$HOME/bin/lockbox" ./cmd/lockbox)
cp "$REPO/demo/fake-op" "$HOME/bin/op"
export PATH="$HOME/bin:$PATH"
git config --global user.name demo >/dev/null; git config --global user.email demo@example.com >/dev/null
for r in "acme-api acme/api" "other acme/other"; do
  set -- $r
  git -C "$HOME/code/$1" init -q
  git -C "$HOME/code/$1" remote add origin "git@github.com:$2.git"
done

cat > "$HOME/.config/lockbox/policy.json" <<POLICY
{
  "accounts": {"work": {"provider": "1password", "kind": "desktop", "id": "DEMOACCOUNT0123456789ABCD"}},
  "secrets":  {"api_token": {"provider": "1password", "account": "work", "ref": "op://demo-vault/api/credential"}},
  "servers":  {"shell": {"kind": "command", "executable": "any", "args": "any"}},
  "roots":    ["$HOME/code"],
  "projects": {"github.com/acme/api": [{"server": "shell", "env": {"API_TOKEN": "api_token"}}]}
}
POLICY
# Pretend the user already approved this policy, so the demo starts unattended.
cp "$HOME/.config/lockbox/policy.json" "$HOME/.lockbox/approved-policy.json"

lockbox unlock >"$SANDBOX/broker.log" 2>&1 &
BROKER=$!
for _ in $(seq 1 100); do [ -S "$HOME/.lockbox/broker.sock" ] && break; sleep 0.1; done
[ -S "$HOME/.lockbox/broker.sock" ] || { cat "$SANDBOX/broker.log"; exit 1; }

cd "$HOME"   # the recording starts in the sandbox home, never in a real directory
asciinema rec --headless --overwrite --quiet --window-size 96x30 \
  --command "bash $REPO/demo/scenes.sh" "$SANDBOX/demo.cast"
agg --font-size 15 --theme dracula --idle-time-limit 3 --last-frame-duration 3 \
  "$SANDBOX/demo.cast" "$REPO/demo/demo.gif" >/dev/null 2>&1
echo "wrote $REPO/demo/demo.gif ($(du -h "$REPO/demo/demo.gif" | cut -f1))"
