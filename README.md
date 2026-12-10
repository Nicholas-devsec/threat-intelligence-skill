# threat-intelligence skill

An [Agent Skill](https://agentskills.io) that gives an AI assistant a structured method for judging whether a domain, IP address, or file hash is malicious. It is not tied to one AI provider: it needs web search and page fetch, falls back to asking you to run lookups, and needs no API keys.

## Layout

```
skills/threat-intelligence/   the skill (the only folder you need)
  SKILL.md                    workflow, principles, false-positive traps
  references/                 source catalog, per-type playbooks, verdict rubric
.agents/skills/               link to the skill, for Codex and GitHub Copilot in this repo
.claude/skills/               link to the skill, for Claude Code in this repo
```

## Install

Clone once, then copy the skill folder to where your tool looks for skills.

```bash
git clone https://github.com/Nicholas-devsec/threat-intelligence-skill
cd threat-intelligence-skill
```

| Tool | Command or step |
|---|---|
| Claude Code | `mkdir -p ~/.claude/skills && cp -r skills/threat-intelligence ~/.claude/skills/` |
| OpenAI Codex | `mkdir -p ~/.agents/skills && cp -r skills/threat-intelligence ~/.agents/skills/` |
| GitHub Copilot | `mkdir -p ~/.copilot/skills && cp -r skills/threat-intelligence ~/.copilot/skills/` |
| claude.ai, Microsoft Copilot, Copilot Studio | Build the ZIP below and upload it in the product's skills settings |

For one project only, copy the folder into that repository's `.claude/skills/` (Claude Code) or `.agents/skills/` (Codex, Copilot).

### ZIP for upload

`SKILL.md` at the root of the ZIP (Microsoft Copilot expects this):

```bash
(cd skills/threat-intelligence && zip -r ../../threat-intelligence.zip .)
```

claude.ai expects the folder itself inside the ZIP:

```bash
(cd skills && zip -r ../threat-intelligence-claude.zip threat-intelligence)
```

Skill support in hosted products depends on your plan and admin settings. Without web search in the host, the skill can only guide you through manual lookups.
