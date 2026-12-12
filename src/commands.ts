import {randomUUID} from 'node:crypto';
import type {BuildInfo, Command, CommandContext, CredentialAccess, Logger, MountControl, Setting, SettingsTab, StyledCell, Subcommand, UiCalls, UiElement} from '../../../src/api.js';
import {accountOf, runGit, unuseAccount, useAccount, type Git} from './git.js';
import {createGrants, type Grants} from './grants.js';
import {DEFAULT_KIND, fieldStatus, missingOf, SSH_KEY, type Kind, type Kinds} from './kinds.js';
import {inventory, reset, rotate} from './migrate.js';
import {checkFields, checkName, type Account, type Store} from './store.js';
import {printStyled, span, table} from './kit.js';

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

/** What the wizard in a yena app sends to create an account: checked here (and by the store) before it is made. */
export function readWizardAdd(v: unknown): {form: string; name: string; kind: string; fields: Record<string, string>; ssh: boolean} {
	const bad = (what: string): never => {
		throw new Error(`Invalid account form: ${what}`);
	};
	const r = (typeof v === 'object' && v !== null ? v : bad('add')) as Record<string, unknown>;
	const text = (x: unknown, what: string, max = 1024): string => (typeof x === 'string' && x.length <= max ? x : bad(what));
	const raw = (typeof r['fields'] === 'object' && r['fields'] !== null && !Array.isArray(r['fields']) ? r['fields'] : bad('fields')) as Record<string, unknown>;
	if (Object.keys(raw).length > 32) bad('fields');
	return {
		form: text(r['form'], 'form', 64),
		name: text(r['name'], 'name', 64),
		kind: text(r['kind'], 'kind', 64),
		fields: Object.fromEntries(Object.entries(raw).map(([k, x]) => [text(k, 'field', 64), text(x, 'field')])),
		ssh: typeof r['ssh'] === 'boolean' ? r['ssh'] : bad('ssh'),
	};
}

const NAME = {name: 'name', description: 'The account'};
const MODULE = {name: 'module', description: 'An installed module'};
const DIR = {name: 'dir', description: 'A directory in the repository (default: the current one)'};
const FIELD_OPTION = {name: '--<field>', value: '<value>', description: 'A public field of the kind (one word)', repeatable: true};

const subcommands: Subcommand[] = [
	{name: 'new', usage: 'account new', description: 'Add an account step by step (also in settings → Accounts)', agent: 'confirm'},
	{
		name: 'list',
		aliases: ['ls'],
		usage: 'account list [kind]',
		description: 'Show the accounts',
		args: [{name: 'kind', description: 'Only accounts of this kind'}],
		agent: 'safe',
	},
	{name: 'show', usage: 'account show <name>', description: 'Public fields, which secrets are set, the SSH key fingerprint', args: [NAME], agent: 'safe'},
	{name: 'fields', usage: 'account fields <name>', description: 'Every field of the account kind: filled in or empty (no values)', args: [NAME], agent: 'safe'},
	{
		name: 'add',
		usage: 'account add <name> [--kind <kind>] [--<field> <value>]… [--no-ssh]',
		description: 'Create an account',
		args: [{name: 'name', description: 'Name of the new account'}],
		options: [
			{name: '--kind', value: '<kind>', description: `Kind of the account (default ${DEFAULT_KIND}); see account kinds`},
			FIELD_OPTION,
			{name: '--no-ssh', description: `No SSH key for a ${DEFAULT_KIND} account`},
		],
		notes: [`A ${DEFAULT_KIND} account gets a new SSH key unless --no-ssh`, 'Secrets are entered afterwards: account secret <name> <field>'],
		agent: 'confirm',
	},
	{
		name: 'set',
		usage: 'account set <name> [--<field> <value>]…',
		description: 'Change public fields of an account',
		args: [NAME],
		options: [FIELD_OPTION],
		notes: ['At least one field'],
		agent: 'confirm',
	},
	{
		name: 'secret',
		usage: 'account secret <name> <field> [--clear]',
		description: 'Enter a secret in a hidden input (never on the command line), or clear it',
		args: [NAME, {name: 'field', description: 'A secret field of the kind'}],
		options: [{name: '--clear', description: 'Remove the secret instead'}],
		agent: 'confirm',
	},
	{name: 'kinds', usage: 'account kinds', description: 'Show the kinds of accounts and their fields', agent: 'safe'},
	{
		name: 'kind',
		usage: 'account kind <subcommand>',
		description: 'Define your own kinds of accounts, or remove them',
		args: [{name: 'subcommand', description: 'add or remove'}],
		agent: 'confirm',
		subcommands: [
			{
				name: 'add',
				usage: 'account kind add <kind> <field>… [--one-of <a,b>]…',
				description: 'Define a kind with its fields',
				args: [
					{name: 'kind', description: 'Name of the new kind'},
					{name: 'field', description: 'A field: <name>, <name>:secret, with a trailing ! when required'},
				],
				options: [{name: '--one-of', value: '<a,b>', description: 'At least one of these fields must be set', repeatable: true}],
				notes: [
					':secret marks a secret field: entered in a hidden input, never shown',
					'A trailing ! marks a required field',
					'Example: account kind add stripe accountId! token:secret!',
				],
				agent: 'confirm',
			},
			{
				name: 'remove',
				aliases: ['rm'],
				usage: 'account kind remove <kind>',
				description: 'Remove a kind that no account uses',
				args: [{name: 'kind', description: 'The kind'}],
				agent: 'confirm',
			},
		],
	},
	{name: 'key', usage: 'account key <name>', description: 'Print the public SSH key of an account', args: [NAME], agent: 'safe'},
	{
		name: 'use',
		usage: 'account use <name> [dir]',
		description: 'Make git in a repository push, pull and commit as the account',
		args: [NAME, DIR],
		agent: 'confirm',
	},
	{name: 'unuse', usage: 'account unuse [dir]', description: 'Stop using an account in a repository', args: [DIR], agent: 'confirm'},
	{name: 'which', usage: 'account which [dir]', description: 'Show which account a repository uses', args: [DIR], agent: 'safe'},
	{name: 'disable', usage: 'account disable <name>', description: 'Stop the account working anywhere', args: [NAME], agent: 'confirm'},
	{name: 'enable', usage: 'account enable <name>', description: 'Let a disabled account work again', args: [NAME], agent: 'confirm'},
	{name: 'remove', aliases: ['rm'], usage: 'account remove <name>', description: 'Delete an account with its secrets and key', args: [NAME], agent: 'confirm'},
	{
		name: 'grants',
		usage: 'account grants',
		description: 'Which modules may use which kinds of credentials',
		notes: ['One line per installed module that declares credentials in its yena.json'],
		agent: 'safe',
	},
	{
		name: 'grant',
		usage: 'account grant <module> [kind]… [--account <name>]…',
		description: 'Let a module use the credentials it declares',
		args: [MODULE, {name: 'kind', description: 'A declared kind (default: every declared kind)'}],
		options: [{name: '--account', value: '<name>', description: 'Only this account of the kinds (repeat for more; default: all of them)', repeatable: true}],
		notes: [
			'The module gets the access its yena.json declares: read, or write (also create and remove)',
			'With --account the module sees and uses only those accounts; a grant without it covers every account of the kinds',
			'Only you can run it, never an assistant',
		],
		agent: 'deny',
	},
	{
		name: 'revoke',
		usage: 'account revoke <module> [kind]…',
		description: 'Take credential access away from a module',
		args: [MODULE, {name: 'kind', description: 'A granted kind (default: all of them)'}],
		notes: ['Only you can run it, never an assistant'],
		agent: 'deny',
	},
	{
		name: 'vault',
		usage: 'account vault <subcommand>',
		description: 'The key that encrypts the stored secrets',
		args: [{name: 'subcommand', description: 'status, rotate or reset'}],
		agent: 'confirm',
		subcommands: [
			{name: 'status', usage: 'account vault status', description: 'Whether the key is there and how many entries it encrypts', agent: 'safe'},
			{
				name: 'rotate',
				usage: 'account vault rotate',
				description: 'Encrypt everything under a new key and drop the old one',
				notes: ['Resumes when run again after an interruption; the old key goes only when all succeeded'],
				agent: 'deny',
			},
			{
				name: 'reset',
				usage: 'account vault reset',
				description: 'Drop the secrets that cannot be decrypted; make a new key if needed',
				notes: ['Asks you to type reset; what can be decrypted stays', 'For a lost key: restore the vault folder from a backup first if you can'],
				agent: 'deny',
			},
		],
	},
];

const USAGE = 'account <subcommand>';

const clip = (s: string) => s.slice(0, 40);

function parseFlags(words: string[], allowKind: boolean): {kind?: string; fields: Record<string, string>} {
	const fields: Record<string, string> = {};
	let kind: string | undefined;
	for (let i = 0; i < words.length; i += 2) {
		const flag = words[i]!;
		const value = words[i + 1];
		if (!flag.startsWith('--') || flag.length < 3) throw new Error(`Expected --<field> <value>, got "${clip(flag)}"`);
		if (value === undefined || value.startsWith('--')) throw new Error(`${clip(flag)} needs a value`);
		const key = flag.slice(2);
		if (key === 'kind') {
			if (!allowKind) throw new Error('The kind of an account cannot change');
			kind = value;
		} else if (key in fields) throw new Error(`${clip(flag)} is given twice`);
		else fields[key] = value;
	}
	return {...(kind !== undefined && {kind}), fields};
}

const fieldText = (a: Account) =>
	Object.entries(a.fields)
		.map(([k, v]) => `${k}=${v}`)
		.join(' ');

function stateCell(a: Account, missing: string[]): StyledCell {
	const parts = [...(a.disabled ? ['disabled'] : []), ...(missing.length > 0 ? [`incomplete: ${missing.join(', ')}`] : [])];
	return parts.flatMap((p, i) => [...(i > 0 ? [', '] : []), span(p, {tone: 'warn'})]);
}

const kindLine = (k: Kind) => {
	const fields = k.fields.map(f => `${f.key}${f.required ? '!' : ''}${f.secret ? ' (secret)' : ''}`);
	const groups = k.oneOf.map(g => `one of ${g.join(' | ')}`);
	return `  ${k.name}${k.builtin ? ' (built in)' : ''}: ${[...fields, ...(k.ssh ? ['SSH key'] : []), ...groups].join(', ')}`;
};

type OpenWizard = (control: MountControl, opts?: {assistant?: boolean}) => UiElement;

// Doer accounts open the user's machines to yena: an assistant run may read their state but never add, change or remove them.
function userOnlyGuard(kind: Kind, sub: string, ctx: CommandContext): void {
	if (byAssistant(ctx) && kind.userOnly) throw new Error(`Accounts of kind "${kind.name}" are only for you to change in the console, never for an assistant (account ${sub})`);
}

function accountsTab(store: Store, openWizard: OpenWizard): SettingsTab {
	const options = [
		{value: 'active', label: 'Active'},
		{value: 'disabled', label: 'Disabled', description: 'Its secrets and key stop working until enabled'},
		{value: 'delete', label: 'Delete', description: 'Removes the account with its secrets and key for good'},
	];
	const settingFor = (a: Account): Setting => ({
		key: `account.${a.name}`,
		label: `${a.name} · ${a.kind}`,
		...(Object.keys(a.fields).length > 0 && {description: fieldText(a)}),
		options,
		get: async () => ((await store.list()).find(x => x.name === a.name)?.disabled ? 'disabled' : 'active'),
		set: async value => {
			if (value === 'delete') await store.remove(a.name);
			else await store.setDisabled(a.name, value === 'disabled');
		},
	});
	return {
		title: 'Accounts',
		actions: [{key: 'account.add', label: 'Add account…', description: 'step by step: kind, name, fields, secrets', open: openWizard, line: 'account new'}],
		settings: store.listSync().map(settingFor),
	};
}

// An assistant's run carries a signal; so does a line the user sent from the yena app (origin 'ui'), which is the user.
const byAssistant = (ctx: CommandContext): boolean => ctx.signal !== undefined && ctx.origin !== 'ui';

async function enterSecret(ctx: CommandContext, label: string, save: (value: string) => Promise<void>): Promise<boolean> {
	if (ctx.dialog) {
		const value = await ctx.dialog.prompt({kind: 'secret', label});
		if (value === undefined || value === '') return false;
		await save(value);
		return true;
	}
	if (!ctx.mount || ctx.headless) throw new Error('"account secret" needs the app (./yena): the secret is typed into a hidden input there');
	const {secretView} = await import('./ui/secret-view.js');
	let result: {saved: boolean; error?: Error} = {saved: false};
	await ctx.mount(control => secretView(control, label, save, (saved, error) => (result = {saved, ...(error && {error})})), {target: 'panel'});
	if (result.error) throw result.error;
	return result.saved;
}

export function createCommand(deps: Deps): Command {
	const {store, kinds, log} = deps;
	const git = deps.git ?? runGit;

	const sshAccount = async (name: string | undefined) => {
		const account = await store.get(checkName(name));
		if (!account.publicKey) throw new Error(`Account "${account.name}" (${account.kind}) has no SSH key`);
		return account;
	};

	const missingFor = async (a: Account): Promise<string[]> => {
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

	const newInApp = async (ctx: CommandContext): Promise<void> => {
		const assistant = byAssistant(ctx);
		const all = kinds.listSync().filter(k => !k.moduleOnly && !(assistant && k.userOnly));
		let created: {kind: Kind; account: Account} | undefined;
		const form = randomUUID();
		forms.set(form, async a => {
			if (created) throw new Error('The account is already made');
			const kind = all.find(k => k.name === a.kind);
			if (!kind) throw new Error(`Unknown kind "${a.kind.slice(0, 32)}"`);
			const account = await store.add({name: checkName(a.name), kind, fields: checkFields(kind, a.fields), ssh: a.ssh && kind.ssh});
			created = {kind, account};
			return account;
		});
		try {
			const taken = (await store.list()).map(a => a.name);
			await ctx.view!({kind: 'module', data: {module: 'account', view: 'wizard', props: {form, kinds: all, taken, ...(assistant && {assistant: true})}}});
		} finally {
			forms.delete(form);
		}
		if (!created) return ctx.print('No account created.');
		const {kind, account} = created;
		const saved: string[] = [];
		for (const field of kind.fields.filter(f => f.secret && f.writer !== 'module')) {
			const done = await enterSecret(ctx, `${field.key} for ${account.name} (empty skips it)`, value =>
				store.setSecret(account.name, field.key, value).then(() => deps.onSecretsChanged?.()),
			);
			if (done) saved.push(field.key);
		}
		const lines = [`Account "${account.name}" (${kind.name}) created`];
		if (saved.length > 0) lines.push(`  Secrets saved: ${saved.join(', ')}`);
		if (account.publicKey) lines.push(`  Add this public key on GitHub${account.fields['login'] ? ` (signed in as ${account.fields['login']})` : ''}: https://github.com/settings/ssh/new`, `  ${account.publicKey}`);
		const missing = missingOf(kind, account, saved);
		if (missing.length > 0) lines.push(`  Still needed: ${missing.join(', ')} (account secret ${account.name} <field>)`);
		for (const l of lines) ctx.print(l);
	};

	let wizard: typeof import('./ui/add-wizard.js') | undefined;
	const loadWizard = async () => (wizard ??= await import('./ui/add-wizard.js'));
	const wizardDeps = {store, kinds, ...(deps.onSecretsChanged && {onSecretsChanged: deps.onSecretsChanged})};
	const openWizard: OpenWizard = (control, opts) => {
		if (!wizard) throw new Error('The form is still loading; press Enter again');
		return wizard.addWizard(control, {...wizardDeps, ...(opts?.assistant && {assistant: true})});
	};

	const grants = deps.grants ?? createGrants(deps.dataDir, log);
	const declarers = () => (deps.build?.modules ?? []).filter(m => Object.keys(m.credentials ?? {}).length > 0);

	async function showGrants(ctx: CommandContext): Promise<void> {
		if (!deps.build) return ctx.print('This yena does not tell which modules declare credentials (an older host)');
		const modules = declarers();
		if (modules.length === 0) return ctx.print('No installed module declares credentials');
		const given = await grants.all();
		const scopes = await grants.scopes();
		const rows: StyledCell[][] = [];
		for (const m of modules) {
			for (const [kind, declared] of Object.entries(m.credentials ?? {})) {
				const granted = given[m.name]?.[kind];
				const effective: CredentialAccess | undefined = granted === undefined ? undefined : declared === 'read' ? 'read' : granted;
				const names = scopes[m.name]?.[kind];
				const reach: StyledCell[] = !effective
					? []
					: [names === undefined ? span('every account', {tone: 'muted'}) : names.length === 0 ? span('no account', {tone: 'warn'}) : `only ${names.join(', ')}`];
				rows.push([
					span(m.name, {bold: true}),
					kind,
					span(`declared ${declared}`, {tone: 'muted'}),
					effective ? span(`granted ${effective}`, {tone: 'ok'}) : span('not granted', {tone: 'warn'}),
					...reach,
				]);
			}
		}
		printStyled(ctx, [table(rows)]);
	}

	async function changeGrants(sub: 'grant' | 'revoke', args: string[], ctx: CommandContext): Promise<void> {
		if (byAssistant(ctx)) throw new Error(`"account ${sub}" is only for you to run in the console, never for an assistant`);
		const positional: string[] = [];
		const named: string[] = [];
		for (let i = 0; i < args.length; i++) {
			const a = args[i]!;
			if (a === '--account' && sub === 'grant') {
				const n = args[++i];
				if (n === undefined) throw new Error('--account needs an account name');
				named.push(checkName(n));
			} else if (a.startsWith('-')) throw new Error(`Unknown option "${clip(a)}". See: account ${sub} help`);
			else positional.push(a);
		}
		const [module, ...kindArgs] = positional;
		if (!module) throw new Error(`Specify the module. Usage: account ${sub} <module> [kind]…`);
		if (sub === 'revoke') {
			const removed = await grants.revoke(module, kindArgs.length > 0 ? kindArgs : undefined);
			log.info('credential grants revoked', {kinds: removed.length});
			return ctx.print(removed.length > 0 ? `✓ ${clip(module)}: ${removed.join(', ')} revoked` : `${clip(module)} had no such grants`);
		}
		if (!deps.build) throw new Error('This yena does not tell which modules declare credentials (an older host); grants need a newer one');
		const installed = deps.build.modules.find(m => m.name === module);
		if (!installed) throw new Error(`Module "${clip(module)}" is not installed. See: mod list`);
		const declared = installed.credentials ?? {};
		if (Object.keys(declared).length === 0) throw new Error(`${installed.name} declares no credentials in its yena.json`);
		const kinds = kindArgs.length > 0 ? kindArgs : Object.keys(declared);
		const allow: Record<string, CredentialAccess> = {};
		for (const kind of kinds) {
			const access = Object.prototype.hasOwnProperty.call(declared, kind) ? declared[kind] : undefined;
			if (!access) throw new Error(`${installed.name} did not declare credentials of kind "${clip(kind)}" in yena.json (declared: ${Object.keys(declared).join(', ')})`);
			allow[kind] = access;
		}
		const scope: Record<string, string[]> = {};
		for (const name of [...new Set(named)]) {
			const a = await store.get(name);
			if (!(a.kind in allow)) throw new Error(`Account "${name}" is of kind "${a.kind}", which this grant does not give (${Object.keys(allow).join(', ')})`);
			(scope[a.kind] ??= []).push(a.name);
		}
		if (named.length > 0) {
			const uncovered = Object.keys(allow).filter(k => !scope[k]);
			if (uncovered.length > 0) throw new Error(`--account names no account of kind ${uncovered.join(', ')}; grant those kinds separately, or name their accounts too`);
		}
		await grants.allow(installed.name, allow, scope);
		log.info('credential grants given', {kinds: Object.keys(allow).length, scoped: Object.keys(scope).length});
		const which = (k: string) => (scope[k] ? `only ${scope[k].join(', ')}` : 'every account');
		ctx.print(`✓ ${installed.name} may now use: ${Object.entries(allow).map(([k, a]) => `${k} (${a}, ${which(k)})`).join(', ')}`);
	}

	async function vaultCommand(args: string[], ctx: CommandContext): Promise<void> {
		const [action] = args;
		switch (action) {
			case 'status': {
				const st = await store.vault.status();
				const counts = await inventory(store);
				const key =
					st.state === 'ok'
						? st.kids.length > 1
							? span(`present (key ${st.current}, a rotation is unfinished)`, {tone: 'warn'})
							: span(`present (key ${st.current})`, {tone: 'ok'})
						: st.state === 'none'
							? span('not made yet', {tone: 'muted'})
							: span('missing or unusable', {tone: 'warn'});
				const label = (text: string) => span(text, {bold: true});
				const rows: StyledCell[][] = [
					[label('Vault key:'), key],
					[label('Encrypted:'), String(counts.encrypted)],
					...(counts.plaintext > 0 ? [[label('Not encrypted yet:'), span(`${counts.plaintext} (encrypted at the next start of yena)`, {tone: 'warn'})]] : []),
					...(counts.undecryptable > 0
						? [[label('Cannot be decrypted:'), span(`${counts.undecryptable} (restore the vault folder from a backup, or: account vault reset)`, {tone: 'error'})]]
						: []),
				];
				return printStyled(ctx, [table(rows)]);
			}
			case 'rotate': {
				if (byAssistant(ctx)) throw new Error('"account vault rotate" is only for you to run in the console, never for an assistant');
				const r = await rotate(store, log);
				deps.onSecretsChanged?.();
				return ctx.print(`✓ Vault key ${r.kid}: ${r.secrets} secret file${r.secrets === 1 ? '' : 's'} and ${r.keys} SSH key${r.keys === 1 ? '' : 's'} re-encrypted, the old key dropped`);
			}
			case 'reset': {
				if (byAssistant(ctx)) throw new Error('"account vault reset" is only for you to run in the console, never for an assistant');
				if (!ctx.dialog && (!ctx.mount || ctx.headless)) throw new Error('"account vault reset" needs the app (./yena): you confirm it by typing there');
				const counts = await inventory(store);
				let confirmed = false;
				const question = `Drop ${counts.undecryptable} entr${counts.undecryptable === 1 ? 'y' : 'ies'} that cannot be decrypted and make a new key if needed? Type reset`;
				if (ctx.dialog) confirmed = (await ctx.dialog.prompt({kind: 'typed', label: question, expect: 'reset'})) === 'reset';
				else {
					const {confirmView} = await import('./ui/confirm-view.js');
					await ctx.mount!(control => confirmView(control, question, 'reset', ok => (confirmed = ok)), {target: 'panel'});
				}
				if (!confirmed) return ctx.print('Cancelled, nothing changed');
				const r = await reset(store, log);
				deps.onSecretsChanged?.();
				return ctx.print(`✓ Vault reset: ${r.secrets} secret${r.secrets === 1 ? '' : 's'} and ${r.keys} SSH key${r.keys === 1 ? '' : 's'} dropped${r.newKey ? ', a new key made' : ''}`);
			}
			case undefined:
				if (ctx.showHelp) return ctx.showHelp(['vault']);
				throw new Error('Usage: account vault status | account vault rotate | account vault reset');
			default:
				throw new Error(`Unknown subcommand "vault ${clip(action)}". See: account vault help`);
		}
	}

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
