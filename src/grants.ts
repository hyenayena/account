import {randomBytes} from 'node:crypto';
import {constants as fsConstants} from 'node:fs';
import {chmod, lstat, mkdir, open, rename, rm, writeFile} from 'node:fs/promises';
import path from 'node:path';
import type {CredentialAccess, Logger} from '../../../src/api.js';
import {NAME} from './fields.js';
import {KIND_NAME} from './kinds.js';
import {noopLog} from './log.js';

export const GRANTS_FILE = 'grants.json';
const MAX_FILE = 64 * 1024;
const MAX_SCOPE = 50;
export const MODULE_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export type ModuleGrants = Record<string, CredentialAccess>;
export type GrantTable = Record<string, ModuleGrants>;
// A kind absent here: every account of it. Present: only the named accounts.
export type ModuleScopes = Record<string, string[]>;
export type ScopeTable = Record<string, ModuleScopes>;
type Loaded = {grants: GrantTable; scopes: ScopeTable};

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
	return {grants, scopes};
}

export function createGrants(dataDir: string, log: Logger = noopLog) {
	const file = path.join(dataDir, GRANTS_FILE);
	let cache: {stamp: string; loaded: Loaded} | undefined;
	let warned: string | undefined;

	const empty = (): Loaded => ({grants: {}, scopes: {}});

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

	async function save({grants, scopes}: Loaded): Promise<void> {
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
		const body = Object.keys(accounts).length > 0 ? {v: 2, grants: sorted, accounts} : {v: 1, grants: sorted};
		const tmp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
		await writeFile(tmp, JSON.stringify(body, null, '\t') + '\n', {mode: 0o600, flag: 'wx'});
		try {
			await rename(tmp, file);
		} catch (error) {
			await rm(tmp, {force: true});
			throw error;
		}
		cache = undefined;
	}

	const copy = ({grants, scopes}: Loaded): Loaded => ({
		grants: Object.fromEntries(Object.entries(grants).map(([m, k]) => [m, {...k}])),
		scopes: Object.fromEntries(Object.entries(scopes).map(([m, k]) => [m, Object.fromEntries(Object.entries(k).map(([kind, names]) => [kind, [...names]]))])),
	});

	return {
		file,
		all: async (): Promise<GrantTable> => copy(await load()).grants,
		scopes: async (): Promise<ScopeTable> => copy(await load()).scopes,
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
		async prune(installed: string[]): Promise<string[]> {
			const loaded = copy(await load());
			const gone = Object.keys(loaded.grants).filter(m => !installed.includes(m));
			if (gone.length === 0) return [];
			for (const m of gone) {
				delete loaded.grants[m];
				delete loaded.scopes[m];
			}
			await save(loaded);
			return gone;
		},
	};
}

export type Grants = ReturnType<typeof createGrants>;
