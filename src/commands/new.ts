import {randomUUID} from 'node:crypto';
import type {CommandContext} from '../../../../src/api.js';
import {type Kind, missingOf} from '../kinds.js';
import {type Account, checkFields, checkName, type SecretsFile, type SecretState} from '../store.js';
import {byAssistant, enterSecret, type OpenWizard} from './args.js';
import type {Deps} from '../commands.js';
import type {Envelope, VaultStatus} from '../vault.js';

export type NewAccountScope = {
	deps: Deps;
	store: {list: () => Promise<Account[]>; listSync: () => Account[]; get: (name: string) => Promise<Account>; add: (input: {name: string; kind: Kind; fields?: Record<string, string>; ssh?: boolean}, now?: number) => Promise<Account>; setFields: (name: string, kind: Kind, fields: Record<string, string>) => Promise<Account>; secretNames: (name: string) => Promise<string[]>; secretStates: (name: string) => Promise<Record<string, SecretState>>; setSecret: (name: string, field: string, value: string | undefined) => Promise<void>; secret: (name: string, field: string) => Promise<string | undefined>; allSecretValues: () => Promise<string[]>; privateKey: (name: string) => Promise<Buffer>; setDisabled: (name: string, disabled: boolean) => Promise<void>; remove: (name: string) => Promise<void>; usesKind: (kind: string) => Promise<boolean>; vault: {dir: string; encrypt: (plain: Buffer | string, aad: string) => Promise<Envelope>; decrypt: (envelope: unknown, aad: string, account: string) => Promise<Buffer>; status: () => Promise<VaultStatus>; currentKid: () => Promise<number>; beginRotation: () => Promise<number>; finishRotation: () => Promise<void>; discardUnusable: () => Promise<boolean>; redact: (text: string) => string}; dirs: {secrets: string; keys: string}; files: {secretFiles: () => Promise<string[]>; keyFiles: () => Promise<{name: string; encrypted: boolean; plain: boolean}[]>; readSecrets: (name: string) => Promise<SecretsFile>; replaceSecrets: (name: string, fields: Record<string, unknown>, expect: Map<string, string>) => Promise<void>; dropSecrets: (name: string, drop: string[]) => Promise<void>; writeEncryptedKey: (name: string, privateKey: Buffer) => Promise<void>; removePlainKey: (name: string) => Promise<void>; forgetKey: (name: string) => Promise<void>; readPlainKey: (name: string) => Promise<Buffer<ArrayBufferLike> | undefined>}};
	kinds: {list: () => Promise<Kind[]>; listSync: () => Kind[]; get: (name: string) => Promise<Kind>; add: (name: string, specs: string[]) => Promise<Kind>; remove: (name: string) => Promise<void>};
	forms: Map<string, (a: {name: string; kind: string; fields: Record<string, string>; ssh: boolean}) => Promise<Account>>;
};

/** `account new`: the steps in the console or in a yena app. */
export function newAccount({deps, store, kinds, forms}: NewAccountScope) {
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

	let wizard: typeof import('../ui/add-wizard.js') | undefined;
	const loadWizard = async () => (wizard ??= await import('../ui/add-wizard.js'));
	const wizardDeps = {store, kinds, ...(deps.onSecretsChanged && {onSecretsChanged: deps.onSecretsChanged})};
	const openWizard: OpenWizard = (control, opts) => {
		if (!wizard) throw new Error('The form is still loading; press Enter again');
		return wizard.addWizard(control, {...wizardDeps, ...(opts?.assistant && {assistant: true})});
	};

	return {loadWizard, openWizard, newInApp};
}
