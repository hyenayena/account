import {constants as fsConstants} from 'node:fs';
import {chmod, lstat, mkdir, open} from 'node:fs/promises';
import path from 'node:path';
import type {CredentialAccess, Logger} from '../../../src/api.js';
import {NAME} from './fields.js';
import {KIND_NAME} from './kinds.js';
import {noopLog, writeFileAtomic} from './deps/host.js';

export const GRANTS_FILE = 'grants.json';
const MAX_FILE = 64 * 1024;
const MAX_SCOPE = 50;
// How long grants wait for a module that has not been installed here yet (an update whose image no longer has it).
export const WAIT_MS = 30 * 24 * 60 * 60 * 1000;
export const MODULE_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export type ModuleGrants = Record<string, CredentialAccess>;
export type GrantTable = Record<string, ModuleGrants>;
// A kind absent here: every account of it. Present: only the named accounts.
export type ModuleScopes = Record<string, string[]>;
export type ScopeTable = Record<string, ModuleScopes>;
// seen: modules with grants that were installed while this file was kept; once gone, they lose their grants.
// waiting: modules with grants that were not installed yet, and since when (ISO time).
type Loaded = {grants: GrantTable; scopes: ScopeTable; seen: string[]; waiting: Record<string, string>};

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function parse(text: string): Loaded | undefined {
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch {
		return undefined;
	}
	if (!isObject(raw) || (raw.v !== 1 && raw.v !== 2) || !isObject(raw.grants)) return undefined;
	const grants: GrantTable = {};
	for (const [module, kinds] of Object.entries(raw.grants)) {
		if (!MODULE_NAME.test(module) || !isObject(kinds)) return undefined;
		const own: ModuleGrants = {};
		for (const [kind, access] of Object.entries(kinds)) {
			if (!KIND_NAME.test(kind) || (access !== 'read' && access !== 'write')) return undefined;
			own[kind] = access;
		}
		grants[module] = own;
	}
	const scopes: ScopeTable = {};
	if (raw.v === 2 && raw.accounts !== undefined) {
		if (!isObject(raw.accounts)) return undefined;
		for (const [module, kinds] of Object.entries(raw.accounts)) {
			if (!MODULE_NAME.test(module) || !isObject(kinds)) return undefined;
			const own: ModuleScopes = {};
			for (const [kind, names] of Object.entries(kinds)) {
				if (!KIND_NAME.test(kind) || !Array.isArray(names) || names.length > MAX_SCOPE) return undefined;
				if (!names.every(n => typeof n === 'string' && NAME.test(n))) return undefined;
				own[kind] = [...new Set(names as string[])];
			}
			scopes[module] = own;
		}
	}
	const seen: string[] = [];
	if (raw.seen !== undefined) {
		if (!Array.isArray(raw.seen) || !raw.seen.every(m => typeof m === 'string' && MODULE_NAME.test(m))) return undefined;
		seen.push(...new Set(raw.seen as string[]));
	}
	const waiting: Record<string, string> = {};
	if (raw.waiting !== undefined) {
		if (!isObject(raw.waiting)) return undefined;
		for (const [module, since] of Object.entries(raw.waiting)) {
			if (!MODULE_NAME.test(module) || typeof since !== 'string' || since.length > 40 || Number.isNaN(Date.parse(since))) return undefined;
			waiting[module] = since;
		}
	}
	return {grants, scopes, seen, waiting};
}

export function createGrants(dataDir: string, log: Logger = noopLog) {
	const file = path.join(dataDir, GRANTS_FILE);
	let cache: {stamp: string; loaded: Loaded} | undefined;
	let warned: string | undefined;

	const empty = (): Loaded => ({grants: {}, scopes: {}, seen: [], waiting: {}});

	const refuse = (stamp: string): Loaded => {
		if (warned !== stamp) log.warn('grants file unreadable: no module has credential access');
		warned = stamp;
		cache = {stamp, loaded: empty()};
		return empty();
	};

	async function load(): Promise<Loaded> {
		let st;
		try {
			st = await lstat(file);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
				cache = undefined;
				return empty();
			}
			return refuse('lstat');
		}
		const stamp = `${st.ino}:${st.mtimeMs}:${st.size}:${st.mode}`;
		if (cache?.stamp === stamp) return cache.loaded;
		if (!st.isFile() || st.size > MAX_FILE) return refuse(stamp);
		let text: string;
		try {
			const handle = await open(file, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
			try {
				text = await handle.readFile('utf8');
			} finally {
				await handle.close();
			}
		} catch {
			return refuse(stamp);
		}
		const loaded = parse(text);
		if (!loaded) return refuse(stamp);
		cache = {stamp, loaded};
		return loaded;
	}

	async function save({grants, scopes, seen, waiting}: Loaded): Promise<void> {
		await mkdir(dataDir, {recursive: true, mode: 0o700});
		await chmod(dataDir, 0o700);
		const sorted: GrantTable = {};
		for (const module of Object.keys(grants).sort()) if (Object.keys(grants[module]!).length > 0) sorted[module] = grants[module]!;
		const accounts: ScopeTable = {};
		for (const module of Object.keys(scopes).sort()) {
			const own: ModuleScopes = {};
			// A scope outlives nothing: without its grant it is dropped, so a later grant starts from "every account".
			for (const kind of Object.keys(scopes[module]!).sort()) if (sorted[module]?.[kind]) own[kind] = [...scopes[module]![kind]!].sort();
			if (Object.keys(own).length > 0) accounts[module] = own;
		}
		// v2 only with scopes: an older account module refuses v2 and so falls back to no grants, never to every account.
		const known = seen.filter(m => sorted[m]).sort();
		const waits = Object.fromEntries(Object.entries(waiting).filter(([m]) => sorted[m] && !known.includes(m)));
		const body = {
			...(Object.keys(accounts).length > 0 ? {v: 2, grants: sorted, accounts} : {v: 1, grants: sorted}),
			...(known.length > 0 && {seen: known}),
			...(Object.keys(waits).length > 0 && {waiting: waits}),
		};
		await writeFileAtomic(file, JSON.stringify(body, null, '\t') + '\n');
		cache = undefined;
	}

	const copy = ({grants, scopes, seen, waiting}: Loaded): Loaded => ({
		grants: Object.fromEntries(Object.entries(grants).map(([m, k]) => [m, {...k}])),
		scopes: Object.fromEntries(Object.entries(scopes).map(([m, k]) => [m, Object.fromEntries(Object.entries(k).map(([kind, names]) => [kind, [...names]]))])),
		seen: [...seen],
		waiting: {...waiting},
	});

	return {
		file,
		all: async (): Promise<GrantTable> => copy(await load()).grants,
		scopes: async (): Promise<ScopeTable> => copy(await load()).scopes,
		/** Modules whose grants wait for them to be installed, and since when. */
		waiting: async (): Promise<Record<string, string>> => copy(await load()).waiting,
		get: async (module: string): Promise<ModuleGrants> => ({...((await load()).grants[module] ?? {})}),
		/** The accounts of a kind the module may use: undefined for every account of it. */
		async accountsOf(module: string, kind: string): Promise<string[] | undefined> {
			const names = (await load()).scopes[module]?.[kind];
			return names === undefined ? undefined : [...names];
		},
		/** Grants the kinds; a kind in `accounts` is limited to those accounts, any other given kind covers every account. */
		async allow(module: string, kinds: ModuleGrants, accounts: ModuleScopes = {}): Promise<void> {
			if (!MODULE_NAME.test(module)) throw new Error(`Invalid module name "${module.slice(0, 40)}"`);
			for (const [kind, names] of Object.entries(accounts)) {
				if (!(kind in kinds)) throw new Error(`Accounts given for kind "${kind.slice(0, 40)}", which is not being granted`);
				if (names.length === 0 || names.length > MAX_SCOPE) throw new Error(`Name 1 to ${MAX_SCOPE} accounts for kind "${kind}"`);
				for (const n of names) if (!NAME.test(n)) throw new Error(`Invalid account name "${n.slice(0, 40)}"`);
			}
			const loaded = copy(await load());
			loaded.grants[module] = {...(loaded.grants[module] ?? {}), ...kinds};
			const own = (loaded.scopes[module] ??= {});
			for (const kind of Object.keys(kinds)) {
				if (accounts[kind]) own[kind] = [...new Set(accounts[kind])];
				else delete own[kind];
			}
			// Only installed modules get grants.
			if (!loaded.seen.includes(module)) loaded.seen.push(module);
			await save(loaded);
		},
		async revoke(module: string, kinds?: string[]): Promise<string[]> {
			const loaded = copy(await load());
			const own = loaded.grants[module] ?? {};
			const removed = Object.keys(own).filter(k => kinds === undefined || kinds.includes(k));
			if (removed.length === 0) return [];
			for (const k of removed) {
				delete own[k];
				delete loaded.scopes[module]?.[k];
			}
			loaded.grants[module] = own;
			await save(loaded);
			return removed;
		},
		/** A removed account leaves every scope, so a new account of that name is not let in by an old grant. */
		async forgetAccount(name: string): Promise<void> {
			const loaded = copy(await load());
			let changed = false;
			for (const own of Object.values(loaded.scopes)) {
				for (const [kind, names] of Object.entries(own)) {
					if (names.includes(name)) {
						own[kind] = names.filter(n => n !== name);
						changed = true;
					}
				}
			}
			if (changed) await save(loaded);
		},
		async dropKinds(kinds: readonly string[]): Promise<void> {
			const loaded = copy(await load());
			let changed = false;
			for (const own of Object.values(loaded.grants)) {
				for (const k of kinds) {
					if (k in own) {
						delete own[k];
						changed = true;
					}
				}
			}
			if (changed) await save(loaded);
		},
		/**
		 * Drops the grants of modules that were removed. A module that was never seen here keeps them for a while: after an
		 * update to an image without the modules, account starts before the others are installed again.
		 */
		async prune(installed: string[], now = Date.now()): Promise<string[]> {
			const loaded = copy(await load());
			const gone: string[] = [];
			let changed = false;
			for (const m of Object.keys(loaded.grants)) {
				if (installed.includes(m)) {
					if (loaded.seen.includes(m)) continue;
					loaded.seen.push(m);
					delete loaded.waiting[m];
				} else if (!loaded.seen.includes(m) && loaded.waiting[m] === undefined) {
					loaded.waiting[m] = new Date(now).toISOString();
				} else if (loaded.seen.includes(m) || now - Date.parse(loaded.waiting[m]!) > WAIT_MS) {
					delete loaded.grants[m];
					delete loaded.scopes[m];
					gone.push(m);
				} else continue;
				changed = true;
			}
			if (changed) await save(loaded);
			return gone;
		},
	};
}

export type Grants = ReturnType<typeof createGrants>;
