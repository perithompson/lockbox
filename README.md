# lockbox

A local, policy-gated secret broker for coding agents and MCP servers. A long-lived Broker holds secrets in memory; `lockbox run -- <command>` launches an allowed command or MCP server with only the secrets its project is granted.

**Status: design only.** No code yet.

- Design: [docs/design.md](docs/design.md)
- Vocabulary: [GLOSSARY.md](GLOSSARY.md)
- Decisions: [docs/adr/](docs/adr/)
- Skill for agents: [skills/lockbox-policy/SKILL.md](skills/lockbox-policy/SKILL.md) (install with `ln -s "$PWD/skills/lockbox-policy" ~/.claude/skills/lockbox-policy`)
