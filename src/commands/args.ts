import type {CommandContext, MountControl, UiElement} from '../../../../src/api.js';
import type {Kind} from '../kinds.js';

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

export const clip = (s: string) => s.slice(0, 40);

export function parseFlags(words: string[], allowKind: boolean): {kind?: string; fields: Record<string, string>} {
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

export type OpenWizard = (control: MountControl, opts?: {assistant?: boolean}) => UiElement;

// Doer accounts open the user's machines to yena: an assistant run may read their state but never add, change or remove them.
export function userOnlyGuard(kind: Kind, sub: string, ctx: CommandContext): void {
	if (byAssistant(ctx) && kind.userOnly) throw new Error(`Accounts of kind "${kind.name}" are only for you to change in the console, never for an assistant (account ${sub})`);
}

// An assistant's run carries a signal; so does a line the user sent from the yena app (origin 'ui'), which is the user.
export const byAssistant = (ctx: CommandContext): boolean => ctx.signal !== undefined && ctx.origin !== 'ui';

export async function enterSecret(ctx: CommandContext, label: string, save: (value: string) => Promise<void>): Promise<boolean> {
	if (ctx.dialog) {
		const value = await ctx.dialog.prompt({kind: 'secret', label});
		if (value === undefined || value === '') return false;
		await save(value);
		return true;
	}
	if (!ctx.mount || ctx.headless) throw new Error('"account secret" needs the app (./yena): the secret is typed into a hidden input there');
	const {secretView} = await import('../ui/secret-view.js');
	let result: {saved: boolean; error?: Error} = {saved: false};
	await ctx.mount(control => secretView(control, label, save, (saved, error) => (result = {saved, ...(error && {error})})), {target: 'panel'});
	if (result.error) throw result.error;
	return result.saved;
}
