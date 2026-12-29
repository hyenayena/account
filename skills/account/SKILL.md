---
name: account
description: Set up and use the user's stored accounts without seeing their secrets - which account a repository commits and pushes as, SSH keys, API keys, own kinds of credentials, why a module has no access - with the account console command. Use when git push or a module fails for lack of access, or when the user wants to add an account, key or token.
commands: account
---

# Accounts

The account module keeps every credential, encrypted. You work with names and public fields and never see a secret.
Use the `account` console command (console tool `mcp__yena__run_command`).

**Never ask for a secret in the chat, and never put one into a command or a file.** `account secret <name> <field>` opens a
hidden input for the user in the app; you only learn `saved` or `Cancelled`. If the user pastes a secret into the chat,
tell them to replace it at the service.

## Look (no question to the user)
- `account list [kind]`, `account show <name>`, `account fields <name>`: what is set and what is missing.
- `account kinds`; `account key <name>`: the public SSH key; `account which <dir>`: the account of a repository.
- `account grants`: which module may use which kinds; `account vault status`.

## Set up (asks the user)
- GitHub: `account add <name> --login <login> --email <address>` makes an SSH key and prints the public one with the link
  where the user adds it. `--no-ssh` leaves the key out. For the API as well: `account secret <name> token`.
- Another service: `account add <name> --kind <kind>`, then `account secret <name> <field>` for each secret field.
- `account new` opens the form for the user instead.
- Your own kind: `account kind add stripe accountId! token:secret!` (`:secret` is hidden, a trailing `!` required,
  `--one-of a,b` for at least one of them).
- `account set <name> --<field> <value>` changes public fields; `account disable|enable|remove <name>`. Removing deletes
  the secrets and the key for good: say so before.

## Git as an account
`account use <name> <absolute path of the repository>` makes git there commit, pull and push as the account, over ssh
remotes only. Then plain `git push` works; `account unuse <dir>` undoes it. When a push is refused, check in this order:
`account which <dir>`, that the remote is ssh, `account show <name>` (disabled, no key), that the public key is on GitHub.

## Only the user
`account grant`, `account revoke`, `account vault rotate|reset`, and accounts of the kinds `doer` and `pin`. Give them the
line to type, such as `account grant github github --account <name>`, and say what it allows. Suggest `--account` to keep
a grant to the accounts that are needed.
