import type {BuildInfo, Command, Logger, StyledCell, UiCalls} from '../../../src/api.js';
import {accountOf, type Git, runGit, unuseAccount, useAccount} from './git.js';
import {createGrants, type Grants} from './grants.js';
import {DEFAULT_KIND, fieldStatus, type Kinds, missingOf, SSH_KEY} from './kinds.js';
import {type Account, checkName, type Store} from './store.js';
import {printStyled, span, table} from './deps/core.js';
import {subcommands, USAGE} from './commands/spec.js';
import {byAssistant, clip, enterSecret, parseFlags, readWizardAdd, userOnlyGuard} from './commands/args.js';
import {fieldText, kindLine, stateCell} from './commands/text.js';
import {accountsTab} from './commands/tab.js';
import {newAccount} from './commands/new.js';
import {grantCommands} from './commands/grants.js';
import {vaultCommands} from './commands/vault.js';

export type Deps = {
	dataDir: string;
	store: Store;
	kinds: Kinds;
	log: Logger;
	grants?: Grants;
	build?: BuildInfo;
	onSecretsChanged?: () => void;
	git?: Git;
	sshAs?: string;
	/** Set in yena's service: the wizard's calls from a yena app (`registerUi`). */
	registerUi?: (calls: UiCalls) => void;
};

export function createCommand(deps: Deps): Command {
	const {store, kinds, log} = deps;
	const git = deps.git ?? runGit;

	const sshAccount = async (name: string | undefined) => {
		const account = await store.get(checkName(name));
		if (!account.publicKey) throw new Error(`Account "${account.name}" (${account.kind}) has no SSH key`);
		return account;
	};

	const missingFor = async (a: Account): Promise<string[]> => {
		// quiet: an account of a kind that is gone is still listed
		const kind = await kinds.get(a.kind).catch(() => undefined);
		return kind ? missingOf(kind, a, await store.secretNames(a.name)) : [];
	};

	// Wizards open in a yena app, by token: the account is made here; its secrets are asked after, in the run's dialog.
	const forms = new Map<string, (a: {name: string; kind: string; fields: Record<string, string>; ssh: boolean}) => Promise<Account>>();
	deps.registerUi?.({
		add: async arg => {
			const {form, ...a} = readWizardAdd(arg);
			const add = forms.get(form);
			if (!add) throw new Error('This form is closed; open it again');
			return add(a);
		},
	});

	const {loadWizard, openWizard, newInApp} = newAccount({deps, store, kinds, forms});

	const grants = deps.grants ?? createGrants(deps.dataDir, log);
	const declarers = () => (deps.build?.modules ?? []).filter(m => Object.keys(m.credentials ?? {}).length > 0);

	const {showGrants, changeGrants} = grantCommands({deps, store, log, grants, declarers});

	const {vaultCommand} = vaultCommands({deps, store, log});

	return {
		name: 'account',
		description: 'Accounts for services; secrets are never shown',
		usage: USAGE,
		args: [{name: 'subcommand', description: 'What to do; see the subcommands'}],
		subcommands,
		agent: 'confirm',
		get settings() {
			void loadWizard().catch(error => log.warn('account form failed to load', {err: error}));
			return accountsTab(store, openWizard);
		},
		run: async ([sub, ...args], ctx) => {
			switch (sub) {
				case 'new': {
					if (!ctx.mount && ctx.view) return newInApp(ctx);
					if (!ctx.mount || ctx.headless) throw new Error('"account new" needs the app (./yena); from a terminal use: account add <name> [--<field> <value>]…');
					await loadWizard();
					await ctx.mount(control => openWizard(control, {assistant: byAssistant(ctx)}), {target: 'panel'});
					return;
				}
				case 'list':
				case 'ls': {
					const accounts = (await store.list()).filter(a => args[0] === undefined || a.kind === args[0]);
					if (accounts.length === 0) return ctx.print(args[0] ? `No ${clip(args[0])} accounts` : 'No accounts. Add one: account new (step by step) or settings → Accounts');
					const rows: StyledCell[][] = [];
					for (const a of accounts) {
						const fields = fieldText(a);
						rows.push([span(a.name, {bold: true}), a.kind, stateCell(a, await missingFor(a)), fields === '' ? '' : span(fields, {tone: 'muted'})]);
					}
					return printStyled(ctx, [table(rows, {head: ['Account', 'Kind', 'State', 'Fields'], flex: 3})]);
				}
				case 'show': {
					const a = await store.get(checkName(args[0]));
					// quiet: an account of a kind that is gone is still shown
					const kind = await kinds.get(a.kind).catch(() => undefined);
					const states = await store.secretStates(a.name);
					const set = Object.keys(states);
					ctx.print(`${a.name} · ${a.kind}${a.disabled ? ' [disabled]' : ''}`);
					for (const f of kind?.fields ?? []) {
						const mark = f.required ? '!' : '';
						if (f.secret) ctx.print(`  ${f.key}${mark}: ${states[f.key] === undefined ? 'not set' : states[f.key] === 'broken' ? 'set (cannot be decrypted)' : 'set (hidden)'}`);
						else ctx.print(`  ${f.key}${mark}: ${a.fields[f.key] ?? '-'}`);
					}
					if (kind?.ssh) ctx.print(`  SSH key: ${a.fingerprint ?? 'none'}`);
					const missing = kind ? missingOf(kind, a, set) : [];
					if (missing.length > 0) ctx.print(`  Missing: ${missing.join(', ')}`);
					return;
				}
				case 'fields': {
					const a = await store.get(checkName(args[0]));
					const kind = await kinds.get(a.kind);
					const states = await store.secretStates(a.name);
					const set = Object.keys(states);
					ctx.print(`${a.name} · ${a.kind}${a.disabled ? ' [disabled]' : ''}`);
					for (const f of fieldStatus(kind, a, set)) {
						const broken = states[f.key] === 'broken' ? ', cannot be decrypted' : '';
						const label = f.key === SSH_KEY ? 'SSH key' : `${f.key}${f.required ? '!' : ''}${f.secret ? ` (secret${broken})` : ''}`;
						ctx.print(`  ${f.set ? '✓' : '✗'} ${label}`);
					}
					const missing = missingOf(kind, a, set);
					ctx.print(missing.length > 0 ? `  Missing: ${missing.join(', ')}` : '  Complete');
					return;
				}
				case 'add': {
					const [name, ...words] = args;
					const noSsh = words.includes('--no-ssh');
					const flags = parseFlags(
						words.filter(w => w !== '--no-ssh'),
						true,
					);
					const kind = await kinds.get(flags.kind ?? DEFAULT_KIND);
					if (kind.moduleOnly) throw new Error(`Accounts of kind "${kind.name}" are made by the ${kind.name === 'pin' ? 'pin' : 'doer'} module`);
					userOnlyGuard(kind, 'add', ctx);
					if (noSsh && !kind.ssh) throw new Error(`--no-ssh: kind "${kind.name}" has no SSH key anyway`);
					const account = await store.add({name: checkName(name), kind, fields: flags.fields, ...(noSsh && {ssh: false})});
					log.info('account added', {kind: kind.builtin ? kind.name : 'custom', fields: Object.keys(flags.fields).length, ssh: account.publicKey !== undefined});
					ctx.print(`✓ Account "${account.name}" (${kind.name}) created`);
					if (account.publicKey) {
						const login = account.fields.login;
						ctx.print(`  Add this public key to the GitHub account${login ? ` ${login}` : ''}: https://github.com/settings/ssh/new`);
						ctx.print(`  ${account.publicKey}`);
						ctx.print(`  Fingerprint: ${account.fingerprint}`);
						ctx.print(`  Then in a repository: account use ${account.name} <repo dir>`);
					}
					const secrets = kind.fields.filter(f => f.secret).map(f => f.key);
					if (secrets.length > 0) ctx.print(`  Secrets (${secrets.join(', ')}): account secret ${account.name} <field>`);
					const missing = missingOf(kind, account, []);
					if (missing.length > 0) ctx.print(`  Still needed: ${missing.join(', ')}`);
					return;
				}
				case 'set': {
					const [name, ...rest] = args;
					const account = await store.get(checkName(name));
					const {fields} = parseFlags(rest, false);
					if (Object.keys(fields).length === 0) throw new Error('Nothing to set. Usage: account set <name> --<field> <value>…');
					const kind = await kinds.get(account.kind);
					userOnlyGuard(kind, 'set', ctx);
					await store.setFields(account.name, kind, fields);
					ctx.print(`✓ ${account.name}: ${Object.keys(fields).join(', ')} updated`);
					return;
				}
				case 'secret': {
					const [name, field, flag] = args;
					const account = await store.get(checkName(name));
					const kind = await kinds.get(account.kind);
					const def = kind.fields.find(f => f.key === field);
					if (!field) throw new Error(`Specify the field: ${kind.fields.filter(f => f.secret).map(f => f.key).join(', ') || 'this kind has no secret fields'}`);
					if (!def?.secret) throw new Error(`"${clip(field)}" is not a secret field of ${kind.name} (secret fields: ${kind.fields.filter(f => f.secret).map(f => f.key).join(', ') || 'none'})`);
					if (def.writer === 'module') throw new Error(`Field "${def.key}" is set by the doer module`);
					userOnlyGuard(kind, 'secret', ctx);
					if (flag !== undefined && flag !== '--clear') throw new Error(`Unknown option "${clip(flag)}"`);
					if (flag === '--clear') {
						await store.setSecret(account.name, field, undefined);
						deps.onSecretsChanged?.();
						return ctx.print(`✓ ${account.name}: ${field} cleared`);
					}
					const saved = await enterSecret(ctx, `${field} for ${account.name} (${kind.name})`, value => store.setSecret(account.name, field, value));
					if (!saved) return ctx.print('Cancelled, nothing saved');
					deps.onSecretsChanged?.();
					log.info('secret saved');
					ctx.print(`✓ ${account.name}: ${field} saved`);
					return;
				}
				case 'kinds':
					for (const k of await kinds.list()) ctx.print(kindLine(k));
					return;
				case 'kind': {
					const [action, name, ...fields] = args;
					if (action === 'add') {
						const kind = await kinds.add(name ?? '', fields);
						return ctx.print(`✓ Kind added:${kindLine(kind).slice(1)}`);
					}
					if (action === 'remove' || action === 'rm') {
						if (!name) throw new Error('Specify the kind');
						if (await store.usesKind(name)) throw new Error(`Accounts of kind "${clip(name)}" exist; remove them first`);
						await kinds.remove(name);
						return ctx.print(`✓ Kind "${name}" removed`);
					}
					if (action === undefined && ctx.showHelp) return ctx.showHelp(['kind']);
					throw new Error('Usage: account kind add <kind> <field>[:secret]… | account kind remove <kind>');
				}
				case 'key':
					return ctx.print((await sshAccount(args[0])).publicKey!);
				case 'use': {
					const account = await sshAccount(args[0]);
					if (account.disabled) throw new Error(`Account "${account.name}" is disabled. Enable it first: account enable ${account.name}`);
					const root = await useAccount(git, args[1] ?? '.', account, deps.dataDir, deps.sshAs);
					log.info('account used in a repository');
					const email = account.fields.email;
					ctx.print(`✓ ${root} now uses "${account.name}" for ssh remotes and commits as ${account.fields.login ?? account.name}${email ? ` <${email}>` : ''}`);
					if (!email) ctx.print(`  No email set, so commits keep the repository's or the global user.email. Set one: account set ${account.name} --email <email>`);
					return;
				}
				case 'unuse':
					return ctx.print(`✓ ${await unuseAccount(git, args[0] ?? '.')} no longer uses a yena account`);
				case 'which': {
					const {root, name} = await accountOf(git, args[0] ?? '.');
					return ctx.print(name ? `${root}: ${name}` : `${root}: no yena account`);
				}
				case 'disable':
				case 'enable': {
					const name = checkName(args[0]);
					userOnlyGuard(await kinds.get((await store.get(name)).kind), sub, ctx);
					await store.setDisabled(name, sub === 'disable');
					return ctx.print(`✓ Account "${name}" ${sub === 'disable' ? 'disabled' : 'enabled'}`);
				}
				case 'remove':
				case 'rm': {
					const name = checkName(args[0]);
					userOnlyGuard(await kinds.get((await store.get(name)).kind), 'remove', ctx);
					await store.remove(name);
					deps.onSecretsChanged?.();
					log.info('account removed');
					return ctx.print(`✓ Account "${name}" deleted with its secrets and key`);
				}
				case 'grants':
					return showGrants(ctx);
				case 'grant':
				case 'revoke':
					return changeGrants(sub, args, ctx);
				case 'vault':
					return vaultCommand(args, ctx);
				case 'help':
				case undefined:
					return ctx.showHelp ? ctx.showHelp() : ctx.print(USAGE);
				default:
					throw new Error(`Unknown subcommand "${clip(String(sub))}". See: account help`);
			}
		},
	};
}
