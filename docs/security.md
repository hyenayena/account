# How secrets stay blind

Encryption, ssh-agents, grants, migration, logging and the known risks. Back to the [README](../README.md).

## In and out

- A secret is typed into core's `SecretInput` (the value lives in a ref and is never rendered) or written by a granted module. Its kind checks it, and it is stored encrypted.
- No command takes a secret as an argument, and no command prints one.
- `deniedPathsFor` gives the claude module the paths its chat denies.

## Encryption at rest

`src/vault.ts` is the only code that touches the key.

- **Cipher:** every secret value and SSH private key is encrypted with AES-256-GCM under a 32-byte key in `vault/key`, with a fresh 12-byte IV per write, in a versioned envelope `{v: 1, kid, iv, ct, tag}`.
- **Bound to its place:** the associated data is `account-secret\0<account>\0<field>` or `account-ssh\0<account>`, so a blob moved to another account or field does not decrypt.
- **Fails closed:** any problem (tampering, another key, an unknown key id, a bad version) gives `A stored secret of account "<name>" cannot be decrypted (tampered or a different vault key)`. There is no plaintext fallback.
- **The key is never replaced silently** while encrypted data exists: `The account vault key is missing or does not match; stored secrets cannot be read. Restore the vault folder from a backup, or run: account vault reset (drops the unreadable secrets)`.
- **The key file** is made exclusively (`link`, never overwritten), read only when it is a regular file (no symlinks), at most 4 KiB. Its base64 is masked in the log once loaded.

**Honest scope.** The key next to the data protects copies of the secrets (backups, a copied folder, accidental output, a single deny gap on `secrets/` or `keys/`), not against code running as the same user that can read both. Against the model the boundary stays the deny rules, which now have two separate things to reach. The one plaintext exception is Claude Code's working copy of a login in the claude module's `config/` (the CLI reads it; denied to the model).

## SSH keys and agents

- **Keys** are generated in node (`generateKeyPairSync('ed25519')`), serialized in memory to OpenSSH format by `src/openssh.ts` and stored only encrypted. The public key and its SHA256 fingerprint are computed in code; `ssh-keygen` is not used.
- **One agent per account:** each enabled account with a key gets its own `ssh-agent` (`src/agent.ts`). The decrypted key is loaded with `ssh-add -` over stdin, so no plaintext key file ever exists, not in `/tmp` either. The agents get only `PATH` from yena's environment.
- **`bin/ssh-as`** signs only through that agent.
- **Inside Claude Code's Bash sandbox** git does not run `ssh-as`, because the sandbox sets its own `GIT_SSH_COMMAND`. So the plugin also writes `ssh_config`: a `Match exec` on the repository's `yena.account` per agent, setting `IdentityAgent`. The image's `/etc/ssh/ssh_config` includes it.

## Grants

You decide which module may use which kinds; account keeps that decision, applies it and logs every use. The host only binds identity: each call to the provider carries the calling module's name and its `yena.json` declaration.

- **Effective access** to a kind is the lower of what the module declares and what was granted.
- **An undeclared kind** is refused even when the grants file names it: `<module> did not declare credentials of kind "<kind>" in yena.json`.
- **No access, or read-only access for a change,** is refused with `CREDENTIAL_ACCESS`.
- `list` returns only kinds the caller may read. For `read`, `write` and `remove` the kind comes from the stored account. A caller that may not use any kind at all is refused before the store is read.

### Limiting a grant to accounts

`account grant <module> <kind> --account <name>…` limits the module to those accounts of the kind.

- `list` leaves the others out. `read`, `write` and `remove` of another account are refused with `CREDENTIAL_ACCESS` (`<module> may not use account "<name>" (its grant for kind "<kind>" names other accounts)`), and so is `create` of an account not named.
- A grant of the kind without `--account` covers every account again; `revoke` drops the list with the grant.
- When an account is removed (command, settings or a module), its name leaves every list, so a new account of the same name is not let in by an old grant. A list can become empty: `no account`.

### The grants file

`grants.json` is 0600, written atomically, never through a symlink, at most 64 KiB, and re-read when it changes. A file that cannot be read or parsed counts as no grants (one warning). At load the grants of modules that were removed are dropped (`grants.prune`).

A module this file has not seen installed yet keeps its grants for 30 days: after an update to an image that no longer holds the modules, account starts before the others are installed again. `account grants` lists them as `not installed`, `account revoke <module>` drops them at once.

**Honest scope.** In one process this is a guard and an audit point, not a hard boundary; the boundary against the model is the chat's policy and sandbox.

## Migration from plaintext

`src/migrate.ts` runs at plugin load before the agents start, under `vault/migrate.lock` (stale after 2 minutes).

- **A plaintext secrets file** of 0.5.0 is encrypted field by field into a temp file, read back, decrypted and compared byte for byte, then renamed over the old file.
- **A plaintext private key** is encrypted to `<name>.enc`, read back and compared, then unlinked.
- It is idempotent and resumable: an `.enc` left by a crash is verified against the plaintext before the plaintext goes.
- Until an entry is migrated it is read as plaintext; a warning at start and `account vault status` count what is left.

## Retired kinds

At load the module removes the accounts of the kinds `anthropic-token` and `claude-login` with their secrets (`src/retire.ts`), drops them from every grant (`grants.dropKinds`) and writes the counts to `retired.json`. A later start changes nothing.

## Logging

No names or values, except the account name in the audit record.

| Record | Level | Fields |
|---|---|---|
| `credential access` | audit, one per call | `{module, op, kind?, account?, outcome: ok\|denied\|missing\|error, errClass?}`; never values or lengths |
| `vault migrated` | | `{secrets, keys}` |
| `vault migration failed` | | `{errClass, step}` |
| `retired credentials removed` | info, at a load that removed something | `{logins, tokens}` |
| `retired credentials not removed` | warn; the next start retries | `{errClass}` |

**The log redactor** masks private key blocks, the vault key, every stored secret value of 6 or more characters, and every string of 16 or more characters inside a stored JSON secret. It leaves e-mail addresses and the `displayName` and `organizationName` fields, so the user's name stays visible in tool output. It is refreshed when a secret changes; undecryptable secrets are skipped with a warning.

## Limits and known risks

- **Losing the key loses the secrets.** Back up the `vault` folder together with `secrets/` and `keys/`. Without it, restore it from a backup or run `account vault reset` (drops what cannot be decrypted; SSH keys must then be made again and added on GitHub).
- **Migrated plaintext files** are unlinked, not securely wiped: their blocks may stay on the disk.
- **`git push` as an account** (from yena, a shell or the chat) needs the account's agent, which yena starts at plugin load (headless console lines too): after the container started, start yena once. `mod install --account` runs inside yena and is unaffected.
- **Same user:** the assistant runs as root in the same container. The files are protected by the chat's policy and sandbox, not by the operating system; the key next to the data does not stop code that can read both.
- **Agent sockets:** anything that can reach one can sign as that account (never read the key): yena, and the chat's Bash, whose sandbox allows unix sockets for this. Disable an account to take its agent away.
- **Modules hold secrets in memory:** grants guard and log the access in one process, they are not a hard boundary.
- **`bin/ssh-as`** is referenced by its absolute path in each repository's `.git/config`; only ssh remotes use the account. `StrictHostKeyChecking=accept-new` trusts a host key on first use.
- **Concurrent changes:** two yena processes changing the same account at the same moment can lose one change (each write is atomic, read-modify-write of one secrets file is not locked).
