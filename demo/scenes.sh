#!/bin/bash
# What the demo recording shows. Run by demo/record.sh inside the sandbox.
prompt() { printf '\033[1;34m%s\033[0m $ ' "${PWD/#$HOME/~}"; }
note()   { printf '\033[2m# %s\033[0m\n' "$1"; sleep 1.4; }
cmd() {
  prompt
  local s="$1" i
  for ((i = 0; i < ${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.025; done
  sleep 0.5; printf '\n'
  eval "$s"
  sleep 1.8
}

clear
note "lockbox: secrets for agents, gated by policy (demo: fake secrets, stand-in for the op CLI)"
cmd "cd ~/code/acme-api"
cmd "lockbox explain"
note "this project is granted API_TOKEN (names only, never values)"
cmd "lockbox run -- sh -c 'echo \"token length: \${#API_TOKEN}\"; echo \"Authorization: Bearer \$API_TOKEN\"'"
note "the command got the secret; if it prints it, lockbox redacts it"
cmd "AMBIENT_TOKEN=oops lockbox run -- sh -c 'echo \"ambient: \${AMBIENT_TOKEN:-scrubbed}\"'"
note "everything not granted is scrubbed from the environment"
cmd "cd ~/code/other"
cmd "lockbox run -- sh -c 'echo \$API_TOKEN'; echo \"exit code: \$?\""
note "no grant here: denied, and the agent is told to stop and ask a human"
sleep 1
