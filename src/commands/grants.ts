import type {CommandContext, CredentialAccess, Logger, ModuleSkill, StyledCell} from '../../../../src/api.js';
import {type Account, checkName, type SecretsFile, type SecretState} from '../store.js';
import {printStyled, span, table} from '../deps/core.js';
import {byAssistant, clip} from './args.js';
import type {Deps} from '../commands.js';
import type {Kind} from '../kinds.js';
import type {Envelope, VaultStatus} from '../vault.js';
import {type GrantTable, type ModuleGrants, type ModuleScopes, type ScopeTable, WAIT_MS} from '../grants.js';

export type GrantCommandsScope = {
	deps: Deps;
	store: {list: () => Promise<Account[]>; listSync: () => Account[]; get: (name: string) => Promise<Account>; add: (input: {name: string; kind: Kind; fields?: Record<string, string>; ssh?: boolean}, now?: number) => Promise<Account>; setFields: (name: string, kind: Kind, fields: Record<string, string>) => Promise<Account>; secretNames: (name: string) => Promise<string[]>; secretStates: (name: string) => Promise<Record<string, SecretState>>; setSecret: (name: string, field: string, value: string | undefined) => Promise<void>; secret: (name: string, field: string) => Promise<string | undefined>; allSecretValues: () => Promise<string[]>; privateKey: (name: string) => Promise<Buffer>; setDisabled: (name: string, disabled: boolean) => Promise<void>; remove: (name: string) => Promise<void>; usesKind: (kind: string) => Promise<boolean>; vault: {dir: string; encrypt: (plain: Buffer | string, aad: string) => Promise<Envelope>; decrypt: (envelope: unknown, aad: string, account: string) => Promise<Buffer>; status: () => Promise<VaultStatus>; currentKid: () => Promise<number>; beginRotation: () => Promise<number>; finishRotation: () => Promise<void>; discardUnusable: () => Promise<boolean>; redact: (text: string) => string}; dirs: {secrets: string; keys: string}; files: {secretFiles: () => Promise<string[]>; keyFiles: () => Promise<{name: string; encrypted: boolean; plain: boolean}[]>; readSecrets: (name: string) => Promise<SecretsFile>; replaceSecrets: (name: string, fields: Record<string, unknown>, expect: Map<string, string>) => Promise<void>; dropSecrets: (name: string, drop: string[]) => Promise<void>; writeEncryptedKey: (name: string, privateKey: Buffer) => Promise<void>; removePlainKey: (name: string) => Promise<void>; forgetKey: (name: string) => Promise<void>; readPlainKey: (name: string) => Promise<Buffer<ArrayBufferLike> | undefined>}};
	log: Logger;
	grants: {file: string; all: () => Promise<GrantTable>; scopes: () => Promise<ScopeTable>; waiting: () => Promise<Record<string, string>>; get: (module: string) => Promise<ModuleGrants>; accountsOf(module: string, kind: string): Promise<string[] | undefined>; allow(module: string, kinds: ModuleGrants, accounts?: ModuleScopes): Promise<void>; revoke(module: string, kinds?: string[]): Promise<string[]>; forgetAccount(name: string): Promise<void>; dropKinds(kinds: readonly string[]): Promise<void>; prune(installed: string[], now?: number): Promise<string[]>};
	declarers: () => {name: string; version: string; credentials?: Record<string, CredentialAccess>; category?: string; skills?: ModuleSkill[]}[];
};

/** Which module may use which account. */
export function grantCommands({deps, store, log, grants, declarers}: GrantCommandsScope) {
	async function showGrants(ctx: CommandContext): Promise<void> {
		if (!deps.build) return ctx.print('This yena does not tell which modules declare credentials (an older host)');
		const modules = declarers();
		const given = await grants.all();
		const here = new Set(deps.build.modules.map(m => m.name));
		const waiting = Object.entries(await grants.waiting()).filter(([name]) => !here.has(name));
		if (modules.length === 0 && waiting.length === 0) return ctx.print('No installed module declares credentials');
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
		for (const [name, since] of waiting) {
			const until = new Date(Date.parse(since) + WAIT_MS).toISOString().slice(0, 10);
			for (const [kind, access] of Object.entries(given[name] ?? {})) {
				rows.push([span(name, {bold: true}), kind, span('not installed', {tone: 'muted'}), span(`granted ${access}`, {tone: 'warn'}), span(`kept until ${until}`, {tone: 'muted'})]);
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

	return {showGrants, changeGrants};
}
