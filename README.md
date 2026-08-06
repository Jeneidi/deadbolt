<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="Deadbolt" width="72" height="72">
  </picture>
</p>

# Deadbolt

Deadbolt audits an owned website across secrets, code, dependencies, access control, its data layer, live surfaces, and LLM prompt injection.

## Install: Claude Code

```text
/plugin marketplace add Jeneidi/deadbolt
/plugin install deadbolt@deadbolt
```

## Install: Codex

Codex CLI 0.144.1 supports plugin marketplaces and installs Deadbolt with these commands, verified against the [official Codex plugin packaging documentation](https://developers.openai.com/plugins/build/plugins):

```sh
codex plugin marketplace add Jeneidi/deadbolt
codex plugin add deadbolt@deadbolt
```

From a cloned checkout, `./install-codex.sh` runs both commands.

## What it checks

- Phase 0: Confirms scope, ownership, consent, target type, and detected stack.
- Phase 1: Scans the working tree, Git history, and built browser artifacts for secrets.
- Phase 2: Reviews source, dependencies, lockfiles, and supply-chain risk.
- Phase 3: Inventories routes and proves anonymous and wrong-user access is denied.
- Phase 4: Tests authorization at the database and storage layer.
- Phase 5: Checks headers, TLS, cookies, CORS, exposed files, and bounded passive DAST.
- Phase 6: Traces LLM trust boundaries and tests applicable prompt-injection channels.
- Phase 7: Produces an evidence-backed report with fixes and re-test commands.

## The tool stack

The maintained inventory is in [skills/deadbolt/references/tools.md](skills/deadbolt/references/tools.md). External tools are optional. Deadbolt uses installed tools and marks unavailable tools as skipped.

## Safety

Deadbolt is non-destructive by default. Active or stateful checks require explicit `--aggressive` consent, staging is preferred, and Deadbolt audits only sites the user owns or is authorized to test.

## The verdict rule

Deadbolt reports CLEAN only when every phase ran and none produced a CRITICAL or HIGH finding. A skipped phase or missing tool forces INCOMPLETE, never CLEAN.
