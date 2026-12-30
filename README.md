# account

Every credential of yena, used blindly. You (or the assistant, with your confirmation) create accounts; secrets are typed only into a hidden input and encrypted at rest; other modules use an account by its name without its secrets reaching the chat, the console or the logs.

| | |
|---|---|
| Category | `storage` |
| Commands | `account` |
| Skill | [skills/account/SKILL.md](skills/account/SKILL.md), how an assistant uses it |
| Settings | the `Accounts` tab |
| Depends on | `core` (its kit's `SecretInput` and `TextField`) |
| Needs on `PATH` | `ssh`, `ssh-agent`, `ssh-add`, `sha256sum`, `git` (all in the yena image) |
| Data | `<YENA_DATA>/account`, see [docs/data.md](docs/data.md) |
| Not exported | everything (`**`): every file is a credential or its index |
| For other modules | `host.credentials` for secrets, `src/public.ts` for the rest |

**More detail**

| Read | When you need |
|---|---|
| [docs/security.md](docs/security.md) | How secrets stay blind: encryption, ssh-agents, grants and audit, migration, logging, known risks |
| [docs/data.md](docs/data.md) | Every file the module keeps, and the code layout |

## Quick start

```
account add work --kind github --login octocat     # the public SSH key is printed with a link
account secret work token                          # opens the hidden input
account use work /workplace/my-project             # git there pushes, pulls and commits as "work"
account grant github github --account work         # lets the github module use it
```

## Kinds

Every account has a kind: the service it is for and the fields it holds. A field is **public** (shown, typed on the command line) or **secret** (never shown, typed only into the hidden input).

Fields are optional unless marked required (`!`). A kind may also have one-of groups: at least one member of each must be set (`ssh` in a group stands for the account's SSH key). An account that lacks something is still saved, because secrets come after `add`; `account list` shows it as `incomplete: …` until it is filled in.

### Built in

| Kind | Fields | Checks and notes |
|---|---|---|
| `github` (default) | `login`, `email`, `token` (secret), an SSH key generated unless `--no-ssh` | The token starts with `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` or `github_pat_`. Group `ssh \| token`: a key for git, a token for the API; either is enough |
| `anthropic-key` | `key` (secret, required) | An Anthropic API key, `sk-ant-…`. A subscription token (`sk-ant-oat…`) is refused |
| `xai-key` | `key` (secret, required) | An xAI API key for the grok module, `xai-…` |
| `gemini-key` | `key` (secret, required) | A Gemini API key (Google AI Studio) for the gemini and voice modules, `AQ.…` or `AIza…` |
| `elevenlabs-key` | `key` (secret, required) | An ElevenLabs API key for the voice module, `sk_…` |
| `doer` | `code` or `peer` (both secret) | `code` is a `YD1-…` pairing code you paste; `peer` is written by the doer module after pairing. User-only |
| `doer-server` | `private` (secret) | The server's key, created and written by the doer module only |
| `pin` | `key` (secret, 64 hex) | The key a pin shares with yena, created and written by the pin module only (`pin pair`). User-only |

User-only: only you add, change or remove these accounts; an assistant is refused.

### Your own

```
account kind add svc user! password:secret apiKey:secret --one-of password,apiKey
```

- `:secret` marks a secret, a trailing `!` a required field.
- Names are a letter, then letters, digits or `_`, at most 32 characters; `ssh` is reserved.
- At most 20 fields and 10 groups. A group has two or more fields that are not required.
- Values of secret fields are 1 to 8192 characters; messages about a refused value never repeat it.
- Kinds live in `kinds.json`. One with accounts cannot be removed. The file cannot set checks or shadow a built-in kind.

### Retired

`anthropic-token` (subscription tokens) and `claude-login` (Claude Code logins) are no longer stored, offered or accepted (`RETIRED_KINDS`): by Anthropic's rules a subscription is used only through Claude Code's own sign-in. `kind add` refuses the names and the kinds file ignores them. How old accounts are removed: [docs/security.md](docs/security.md#retired-kinds).

## Commands

`help account` (and `account <subcommand> help`) gives the generated usage. In short:

### Accounts

| Command | Assistant | What it does |
|---|---|---|
| `account new` | confirm | The step-by-step form (as in settings → Accounts) in the console panel; needs the app |
| `account list [kind]` (`ls`) | safe | A table: account, kind, State (`disabled`, `incomplete: …`), public fields |
| `account show <name>` | safe | Public fields; `set (hidden)`, `not set` or `set (cannot be decrypted)` for each secret; the SSH key fingerprint or `none`; `Missing: …` |
| `account fields <name>` | safe | Every field of the kind as `✓`/`✗`, no values; then `Complete` or `Missing: …` |
| `account add <name> [--kind <kind>] [--<field> <value>]… [--no-ssh]` | confirm | Creates an account. A `github` one gets an ed25519 key unless `--no-ssh`; the public key is printed with a link. Secret fields are refused |
| `account set <name> --<field> <value>…` | confirm | Changes public fields |
| `account secret <name> <field> [--clear]` | confirm | Opens the hidden input in the console panel (the kind checks the value), or clears the secret. Needs the app |
| `account disable\|enable <name>` | confirm | A disabled account gives no secrets to modules and fails in every repository that uses it |
| `account remove <name>` (`rm`) | confirm | Deletes the account with its secrets and key |
| `account kinds`, `account kind add\|remove …` | safe / confirm | The kinds; define or remove your own |

### Git

| Command | Assistant | What it does |
|---|---|---|
| `account key <name>` | safe | The public SSH key |
| `account use <name> [dir]` | confirm | Makes git in a repository push, pull and commit as the account: `core.sshCommand` through `bin/ssh-as`, `user.name`, `user.email`, `yena.account` |
| `account unuse [dir]` | confirm | Undoes it |
| `account which [dir]` | safe | Shows it |

### Access for modules and the vault

| Command | Assistant | What it does |
|---|---|---|
| `account grants` | safe | A table, a row per kind that an installed module declares: `declared …`, then `granted …` with `every account`, `only <names>` or `no account`, or `not granted`; also grants that wait for a module not installed yet |
| `account grant <module> [kind]… [--account <name>]…` | deny | Gives the module the access its `yena.json` declares, for the given kinds (none: all declared). With `--account`, only those accounts; every kind granted must get one |
| `account revoke <module> [kind]…` | deny | Takes the grants away (none: all of them) |
| `account vault status` | safe | `Vault key` (present with its id, not made yet, or missing or unusable), `Encrypted`, and `Not encrypted yet` / `Cannot be decrypted` when any |
| `account vault rotate` | deny | A new key; everything is re-encrypted and verified, and the old key is dropped only when all succeeded (run again to resume) |
| `account vault reset` | deny | After you type `reset`: drops the secrets and SSH keys that cannot be decrypted, and makes a new key when none is usable. Needs the app |

### Rules for all of them

- `grant` refuses modules that are not installed, kinds they did not declare and accounts of other kinds.
- `grant`, `revoke`, `vault rotate` and `vault reset` are also refused for any assistant run (`ctx.signal`), and the scheduler refuses them through their `deny` policy.
- There is no export command.
- Account names: `a-z`, `0-9`, `-`, `_`, at most 32 characters. Values are single words (the console splits on whitespace).
- When the assistant runs `account secret`, the hidden input opens in the console panel for you to type. The assistant gets only the `saved` or `Cancelled` line.

## Settings

The `Accounts` tab, read when the settings screen opens:

- **`▸ Add account…`** opens the step-by-step form: the kind, the name, each public field, for `github` whether to generate an SSH key, then each secret in core's hidden input.
  - Empty Enter skips a secret; Esc skips the rest and keeps the account. A value its kind refuses shows the reason and the input asks again.
  - The last screen shows what was created, the public key with the GitHub link (`c` copies it), and what is still needed.
- **One row per account** (`name · kind`, public fields) with `Active`, `Disabled` and `Delete`.

## For other modules

### Secrets: only through the host's credential channel

Never through an import.

1. Declare the kinds you use in your `yena.json`: `"credentials": {"anthropic-key": "write"}`. `write` includes read, create and remove.
2. Use `host.credentials`: `grants()`, `list(kind?)`, `read(account, field)`, `write(account, field, value | undefined)`, `create({name, kind, fields?})`, `remove(account)`.
3. Handle a refusal: nothing works until the user runs `account grant <module>`. It throws with `code: 'CREDENTIAL_ACCESS'` and the hint `account grant <module>`.
4. Register a redactor for every value you read. Never print, log or hand it to an assistant.

### Everything else: `src/public.ts`

Import it through your adapter `src/deps/account.ts`, with `account` in `dependencies`. It has no secret values.

| Export | What it gives |
|---|---|
| `accountsFor(ownDataDir)` | `kinds()`, `list(kind?)`, `get(name)` → `{name, kind, fields, secrets (names of the set ones), disabled, ssh, missing}` |
| `deniedPathsFor(ownDataDir)` | Everything in the account data dir an assistant must not reach: the accounts file, the kinds file, `secrets`, `keys`, `disabled`, `vault` and the grants file. Not `ssh_config`, which ssh reads in the chat's sandboxed Bash. `secretDirsFor` is a deprecated alias |
| `accountDataDirFor(ownDataDir)` | This module's data dir; only account knows the layout |
| `retiredCredentialsFor(ownDataDir)` | `{at, logins, tokens}` of the one-time retirement (`retired.json`), or undefined. Counts only, no names; not in `deniedPathsFor` |

### Private modules

At load the plugin registers a resolver with the host (`host.registerGitSsh`), so `mod install --account <name> <module>…` fetches over ssh with `GIT_SSH_COMMAND` set to `bin/ssh-as` (`gitSshResolver` in `git.ts`). The account must exist, be enabled and have an SSH key with read access to the repository. It signs through the account's agent, which yena runs.

## Development

`npm run typecheck`, `npm test`, inside the yena tree with core installed (`tsc` and `tsx` come from `/app/node_modules`). Tests that load the plugin use `createPlugin({agents: false})`.
