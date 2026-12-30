# Files and code layout

Back to the [README](../README.md).

## Data

Under `<YENA_DATA>/account` (dir 0700; files 0600, written atomically through an exclusive temp file):

| Path | What it holds |
|---|---|
| `accounts.json` | `{v: 2, accounts: [{name, kind, fields: {public…}, publicKey?, fingerprint?, createdAt}]}`. Version 1 of 0.1.0 (GitHub only) is read as kind `github` |
| `kinds.json` | `{v: 1, kinds: [{name, fields: [{key, secret, required}], oneOf?}]}`; built-in kinds are not stored |
| `secrets/<name>.json` (dir 0700) | `{v: 2, fields: {field: envelope}}`. The plaintext `{field: value}` of 0.5.0 is still read until migrated |
| `keys/` (0700) | `<name>.enc` (encrypted private key), `<name>.pub` (public key, 0644), `<name>.disabled` (marker `ssh-as` checks) |
| `vault/` (0700) | `key` (0600: `{v: 1, current, keys: [{kid, key}]}`; two keys only during a rotation), `migrate.lock` while migrating, `key.unusable` after a reset moved an unusable key aside |
| `grants.json` | `{v: 1, grants: {module: {kind: 'read'\|'write'}}}`, or `{v: 2, grants: …, accounts: {module: {kind: [account…]}}}` when any grant names accounts (at most 50 per kind). An older account module refuses v2 and so falls back to no grants, never to every account. `seen: [module…]`: modules with grants that were installed here; `waiting: {module: time}`: ones that were not yet, and since when |
| `disabled/<name>` | Marker of a disabled account |
| `retired.json` (0600) | `{v: 1, at, logins, tokens}`: how many subscription logins and tokens the retirement of their kinds removed (added to on each removal; no names, no values). Written only when something was removed |
| `ssh_config` (0644) | Rewritten after every agent sync; included by the image's ssh config |

Outside it, on tmpfs: `/tmp/yena-account-<uid>-<12 hex of sha256(data dir)>/` (0700) with `<name>.sock` and `<name>.pid` of each agent. `bin/ssh-as` builds the same path.

## Code

| File in `src/` | What it holds |
|---|---|
| `index.ts` | The plugin: redactors, migration and retirement at load, provider registration, grant pruning |
| `commands.ts`, `commands/` | The `account` command and the settings tab; a file each for the larger parts |
| `kinds.ts` | Built-in, retired and own kinds |
| `validate.ts` | Secret checks, JSON leaves for the redactor |
| `store.ts` | Accounts, encrypted secrets and keys |
| `vault.ts` | The key and the envelopes |
| `migrate.ts` | Migration, rotation, reset, counts |
| `retire.ts` | Removal of the retired kinds' accounts, `retired.json` |
| `grants.ts` | The grants file |
| `provider.ts` | The credential provider: checks and audit |
| `openssh.ts`, `agent.ts`, `git.ts` | Key generation, the ssh-agents, git |
| `public.ts` | The entry for other modules |
| `ui/` | Form, hidden input, typed confirmation |

`bin/ssh-as` is the ssh command git uses.

Tests: `tests/{store,kinds,validate,vault,migrate,openssh,provider,git,agent,commands,public,retire}.test.ts`, `tests/ui/wizard.test.tsx`. `agent.test.ts` and `openssh.test.ts` also run the real `ssh-agent`.
