---
name: wrr
description: Read-only preview stub for the WRR gateway skill. Shows build-embedded documentation via `wrr skill show`; it does not install or modify anything.
---

# WRR Skill Preview Stub (not installed)

This file is a thin preview template only. It is **not installed** into any
agent pool, home directory, catalog, or skill loop, and `wrr skill show` never
installs, copies, or writes skills.

## Read the authoritative docs

Use the Rust CLI, whose topic content is compiled from the repository's active
docs with `include_str!` (single source, no duplicated drift):

```sh
wrr skill show --list
wrr skill show --list --json
wrr skill show overview
wrr skill show groups-and-status --json
wrr skill show channels-and-waterfall
wrr skill show cli-and-json --json
```

Topics: `overview`, `groups-and-status`, `channels-and-waterfall`,
`cli-and-json`. With no topic, `overview` is shown. Unknown topics exit
non-zero.

`--json` emits `wrr.skill.v1` in two shapes:

- List (`wrr skill show --list --json`): top-level `schema_version`,
  `installed`, and `topics`; each topic entry has `id`, `title`,
  `description`, `source_docs`, and `content_bytes`.
- Single topic (`wrr skill show <topic> --json`): top-level `schema_version`,
  `topic`, `title`, `description`, `source_docs`, `content_bytes`, `content`,
  and `installed` (always `false`).

`skill show` is pure offline read-only documentation: it dispatches before
profile/direct-key validation, so a broken `--profile`/`WRR_PROFILE_PATH` or
residual `WRR_DIRECT_HUB_KEY` cannot block it. Data commands (`query`, `open`)
still enforce those permission and profile checks.

Sources of truth (embedded at build time): `README.md` and
`docs/channel-matrix.md`. Historical verification reports are archives, not
current contract sources.

## Boundaries

- Read-only documentation preview: no installation, no state writes,
  no network calls, no model calls, and no secret reads or exposure.
- Never copy docs into this stub or into Rust literals; fix the active docs
  instead and rebuild.
- Do not push, deploy, merge `main`, restart services, or alter the live
  `~/.local/bin/wrr`, catalog/skill-loop, or other worktrees.
- Persuasion/authorization boundaries stay in the embedded docs: fail-closed
  permission and paid gates, verification-wall gate, honest `wrr.status.v1`
  states, and isolation profiles.
- Stop and report on HTTP 403/429 or quota exhaustion; never work around a
  denied or exhausted channel.
