import assert from 'node:assert/strict';
import {readFile, rm, stat, symlink, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {test} from 'node:test';
import type {CredentialAccess, CredentialCaller, Logger} from '../../../src/api.js';
import {createGrants} from '../src/grants.js';
import {BUILTIN_KINDS, createKinds} from '../src/kinds.js';
import {createProvider} from '../src/provider.js';
import {createStore, type Store} from '../src/store.js';
import {tmp} from './helpers.js';

const kind = (name: string) => BUILTIN_KINDS.find(k => k.name === name)!;
const KEY = 'sk-ant-api03-' + 'Gen3rated_'.repeat(4);
const KEY2 = 'sk-ant-api03-' + 'Secondary_'.repeat(4);

const caller = (declared: Record<string, CredentialAccess>, module = 'claude'): CredentialCaller => ({module, declared: Object.freeze({...declared})});

function recordingLog() {
	const records: {level: string; msg: string; fields?: Record<string, unknown>}[] = [];
	const log: Logger = {
		error: (msg, fields) => void records.push({level: 'error', msg, ...(fields && {fields: fields as Record<string, unknown>})}),
		warn: (msg, fields) => void records.push({level: 'warn', msg, ...(fields && {fields: fields as Record<string, unknown>})}),
		info: (msg, fields) => void records.push({level: 'info', msg, ...(fields && {fields: fields as Record<string, unknown>})}),
		debug: (msg, fields) => void records.push({level: 'debug', msg, ...(fields && {fields: fields as Record<string, unknown>})}),
		child: () => log,
		addRedactor() {},
	};
	return {log, records};
}

function counting(store: Store): {store: Store; calls: string[]} {
	const calls: string[] = [];
	const wrapped = {...store} as Record<string, unknown>;
	for (const [name, fn] of Object.entries(store)) {
		if (typeof fn === 'function') wrapped[name] = (...args: unknown[]) => (calls.push(name), (fn as (...a: unknown[]) => unknown)(...args));
	}
	return {store: wrapped as Store, calls};
}

async function setup() {
	const dir = await tmp();
	const raw = createStore(dir);
	await raw.add({name: 'key1', kind: kind('anthropic-key')});
	await raw.setSecret('key1', 'key', KEY);
	await raw.add({name: 'key2', kind: kind('anthropic-key')});
	await raw.setSecret('key2', 'key', KEY2);
	await raw.add({name: 'gh', kind: kind('github'), ssh: false});
	await raw.setSecret('gh', 'token', 'ghp_' + 'g'.repeat(36));
	const {store, calls} = counting(raw);
	const {log, records} = recordingLog();
	const grants = createGrants(dir, log);
	let refreshed = 0;
	const provider = createProvider({store, kinds: createKinds(dir), grants, log, onSecretsChanged: () => void refreshed++});
	return {dir, raw, calls, provider, grants, records, refreshed: () => refreshed};
}

const all = {'anthropic-key': 'write', github: 'write'} as const;

test('an ungranted module gets nothing: every call is refused with CREDENTIAL_ACCESS and the store is never touched', async () => {
	const {provider, calls, records} = await setup();
	const me = caller(all);
	const denied = {code: 'CREDENTIAL_ACCESS', message: /^claude may not (read|change) credentials.*Allow it \(only you can, not an assistant\): account grant claude$/};
	await assert.rejects(provider.list(undefined, me), denied);
	await assert.rejects(provider.list('anthropic-key', me), {code: 'CREDENTIAL_ACCESS', message: 'claude may not read credentials of kind "anthropic-key". Allow it (only you can, not an assistant): account grant claude'});
	await assert.rejects(provider.read('key1', 'key', me), denied);
	await assert.rejects(provider.write('key1', 'key', KEY, me), denied);
	await assert.rejects(provider.create({name: 'n', kind: 'anthropic-key'}, me), {code: 'CREDENTIAL_ACCESS', message: /may not change credentials of kind "anthropic-key"/});
	await assert.rejects(provider.remove('key1', me), denied);
	assert.deepEqual(calls, []);
	assert.deepEqual(await provider.grants(me), [
		{kind: 'anthropic-key', declared: 'write'},
		{kind: 'github', declared: 'write'},
	]);
	assert.deepEqual(records.filter(r => r.msg === 'credential access').map(r => r.fields!.outcome), ['denied', 'denied', 'denied', 'denied', 'denied', 'denied', 'ok']);
});

test('an undeclared kind is refused even when the grants file has it', async () => {
	const {provider, grants} = await setup();
	await grants.allow('claude', {'anthropic-key': 'write', github: 'write'});
	const me = caller({'anthropic-key': 'write'});
	await assert.rejects(provider.list('github', me), {message: 'claude did not declare credentials of kind "github" in yena.json'});
	await assert.rejects(provider.read('gh', 'token', me), {message: 'claude did not declare credentials of kind "github" in yena.json'});
	assert.deepEqual((await provider.list(undefined, me)).map(a => a.name), ['key1', 'key2'], 'list shows only granted, declared kinds');
	await assert.rejects(provider.list(undefined, caller({})), {message: 'claude did not declare any credentials in yena.json'});
});

test('granted: list, read, write, create and remove; read of a disabled account is undefined', async () => {
	const {provider, grants, raw, refreshed} = await setup();
	await grants.allow('claude', {...all});
	const me = caller(all);
	assert.deepEqual((await provider.list('anthropic-key', me)).map(a => a.name), ['key1', 'key2']);
	assert.deepEqual((await provider.list(undefined, me)).map(a => a.name), ['key1', 'key2', 'gh']);
	assert.ok(!JSON.stringify(await provider.list(undefined, me)).includes('sk-ant'), 'list carries no values');
	assert.equal(await provider.read('key1', 'key', me), KEY);
	assert.equal(await provider.read('key2', 'key', me), KEY2);
	const made = await provider.create({name: 'key3', kind: 'anthropic-key'}, me);
	assert.deepEqual(made, {name: 'key3', kind: 'anthropic-key', fields: {}, secrets: [], disabled: false, missing: ['key']});
	await provider.write('key3', 'key', KEY2, me);
	assert.equal(refreshed(), 1, 'a write refreshes the redactor');
	assert.equal(await provider.read('key3', 'key', me), KEY2);
	assert.equal(await provider.read('gh', 'login', me).catch((e: Error) => e.message), 'Kind "github" has no secret field "login"');
	await assert.rejects(provider.write('key1', 'key', 'not-a-key', me), {message: 'Not an Anthropic API key (sk-ant-…)'});
	await raw.setDisabled('key1', true);
	assert.equal(await provider.read('key1', 'key', me), undefined);
	await provider.write('key2', 'key', undefined, me);
	assert.equal(await provider.read('key2', 'key', me), undefined);
	await provider.remove('key3', me);
	await assert.rejects(provider.read('key3', 'key', me), /does not exist/);
	assert.equal(refreshed(), 3);
});

test('a module cannot create SSH accounts', async () => {
	const {provider, grants} = await setup();
	await grants.allow('claude', {github: 'write'});
	await assert.rejects(provider.create({name: 'x', kind: 'github'}, caller({github: 'write'})), /are made by the user \(account add\), not by a module/);
});

test('a read grant cannot write, create or remove; effective access is min(declared, granted)', async () => {
	const {provider, grants} = await setup();
	await grants.allow('claude', {'anthropic-key': 'read', github: 'write'});
	const me = caller({'anthropic-key': 'write', github: 'read'});
	assert.equal(await provider.read('key1', 'key', me), KEY);
	await assert.rejects(provider.write('key1', 'key', KEY, me), {code: 'CREDENTIAL_ACCESS', message: 'claude may not change credentials. Allow it (only you can, not an assistant): account grant claude'});
	await assert.rejects(provider.remove('key1', me), {code: 'CREDENTIAL_ACCESS'});
	await assert.rejects(provider.create({name: 'k2', kind: 'anthropic-key'}, me), {code: 'CREDENTIAL_ACCESS'});
	assert.equal(await provider.read('gh', 'token', me), 'ghp_' + 'g'.repeat(36));
	await assert.rejects(provider.write('gh', 'token', 'ghp_' + 'h'.repeat(36), me), {code: 'CREDENTIAL_ACCESS'}, 'declared read caps a write grant');
	assert.deepEqual(await provider.grants(me), [
		{kind: 'anthropic-key', declared: 'write', granted: 'read'},
		{kind: 'github', declared: 'read', granted: 'read'},
	]);
});

test('a revoke takes effect on the next call', async () => {
	const {provider, grants} = await setup();
	await grants.allow('claude', {'anthropic-key': 'read'});
	const me = caller({'anthropic-key': 'read'});
	assert.equal(await provider.read('key1', 'key', me), KEY);
	await createGrants(path.dirname(grants.file)).revoke('claude');
	await assert.rejects(provider.read('key1', 'key', me), {code: 'CREDENTIAL_ACCESS'});
});

test('a corrupt or symlinked grants file means no grants', async () => {
	const {provider, grants, records} = await setup();
	const me = caller({'anthropic-key': 'read'});
	await writeFile(grants.file, '{"v":1,"grants":');
	await assert.rejects(provider.read('key1', 'key', me), {code: 'CREDENTIAL_ACCESS'});
	assert.ok(records.some(r => r.level === 'warn' && r.msg.startsWith('grants file unreadable')));
	const real = path.join(await tmp(), 'grants.json');
	await writeFile(real, JSON.stringify({v: 1, grants: {claude: {'anthropic-key': 'read'}}}));
	await rm(grants.file);
	await symlink(real, grants.file);
	await assert.rejects(provider.read('key1', 'key', me), {code: 'CREDENTIAL_ACCESS'});
});

test('grants are pruned for modules that are not installed; written 0600, atomically', async () => {
	const {grants} = await setup();
	await grants.allow('claude', {'anthropic-key': 'read'});
	await grants.allow('gone', {'anthropic-key': 'read'});
	assert.deepEqual(await grants.prune(['claude', 'core']), ['gone']);
	assert.deepEqual(await grants.all(), {claude: {'anthropic-key': 'read'}});
	assert.equal((await stat(grants.file)).mode & 0o777, 0o600);
});

test('grants wait for modules not installed yet, for 30 days, and go once a module that was here is removed', async () => {
	const {grants} = await setup();
	const day = 24 * 60 * 60 * 1000;
	const now = Date.parse('2026-12-30T00:00:00Z');
	const old = {v: 2, grants: {pin: {pin: 'write'}, voice: {'gemini-key': 'read'}, github: {github: 'read'}}, accounts: {github: {github: ['work']}}};
	await writeFile(grants.file, JSON.stringify(old));
	assert.deepEqual(await grants.prune(['account', 'core'], now), [], 'the first start of an image without the modules');
	assert.deepEqual(await grants.waiting(), {pin: '2026-12-30T00:00:00.000Z', voice: '2026-12-30T00:00:00.000Z', github: '2026-12-30T00:00:00.000Z'});
	assert.deepEqual(await grants.prune(['account', 'core', 'pin', 'github'], now + day), []);
	assert.deepEqual(Object.keys(await grants.waiting()), ['voice']);
	assert.deepEqual(await grants.accountsOf('github', 'github'), ['work'], 'the limit to an account stays');
	assert.deepEqual(await grants.prune(['account', 'core', 'pin'], now + 2 * day), ['github'], 'it was here and is removed');
	assert.deepEqual(await grants.prune(['account', 'core', 'pin'], now + 30 * day), []);
	assert.deepEqual(await grants.prune(['account', 'core', 'pin'], now + 31 * day), ['voice']);
	assert.deepEqual(await grants.all(), {pin: {pin: 'write'}});
	await grants.revoke('pin');
	assert.deepEqual(JSON.parse(await readFile(grants.file, 'utf8')), {v: 1, grants: {}});
});

test('one audit record per call, metadata only: no value, no length', async () => {
	const {provider, grants, records} = await setup();
	await grants.allow('claude', {...all});
	const me = caller(all);
	await provider.read('key1', 'key', me);
	await provider.write('key2', 'key', KEY2, me);
	await provider.create({name: 'key3', kind: 'anthropic-key'}, me);
	await provider.write('key3', 'key', KEY2, me);
	await provider.read('ghost', 'key', me).catch(() => undefined);
	await provider.list(undefined, me);
	const audit = records.filter(r => r.msg === 'credential access');
	assert.equal(audit.length, 6);
	assert.deepEqual(audit[0]!.fields, {module: 'claude', op: 'read', kind: 'anthropic-key', account: 'key1', outcome: 'ok'});
	assert.deepEqual(audit[4]!.fields, {module: 'claude', op: 'read', account: 'ghost', outcome: 'missing'});
	const text = JSON.stringify(records);
	for (const secret of [KEY, KEY2]) assert.ok(!text.includes(secret));
	assert.ok(audit.every(r => !Object.keys(r.fields!).some(k => /length|size|value/i.test(k))));
});

test('a module never creates a doer account; it creates a doer-server account and writes its checked key', async () => {
	const {provider, grants} = await setup();
	const doerGrants = {doer: 'write', 'doer-server': 'write'} as const;
	await grants.allow('doer', {...doerGrants});
	const me = caller(doerGrants, 'doer');
	await assert.rejects(provider.create({name: 'mac', kind: 'doer'}, me), /Accounts of kind "doer" are added by the user/);
	await provider.create({name: 'server', kind: 'doer-server'}, me);
	await assert.rejects(provider.write('server', 'private', 'nope', me), /Not an X25519 private key/);
	await provider.write('server', 'private', 'ef'.repeat(32), me);
	assert.equal(await provider.read('server', 'private', me), 'ef'.repeat(32));
});

test('the pin module creates pin accounts and writes their checked key', async () => {
	const {provider, grants} = await setup();
	await grants.allow('pin', {pin: 'write'});
	const me = caller({pin: 'write'}, 'pin');
	await provider.create({name: 'pin-desk', kind: 'pin'}, me);
	await assert.rejects(provider.write('pin-desk', 'key', 'nope', me), /Not a pin key/);
	await provider.write('pin-desk', 'key', 'ab'.repeat(32), me);
	assert.equal(await provider.read('pin-desk', 'key', me), 'ab'.repeat(32));
});

test('a grant limited to accounts: list, read, write, remove and create keep to them', async () => {
	const {provider, grants, raw} = await setup();
	await raw.add({name: 'gh2', kind: kind('github'), ssh: false});
	await raw.setSecret('gh2', 'token', 'ghp_' + 'z'.repeat(36));
	await grants.allow('claude', {github: 'write', 'anthropic-key': 'read'}, {github: ['gh2']});
	const me = caller({github: 'write', 'anthropic-key': 'read'});
	assert.deepEqual((await provider.list('github', me)).map(a => a.name), ['gh2']);
	assert.deepEqual((await provider.list(undefined, me)).map(a => a.name), ['key1', 'key2', 'gh2'], 'an unscoped kind still shows every account');
	assert.equal(await provider.read('gh2', 'token', me), 'ghp_' + 'z'.repeat(36));
	const outside = {code: 'CREDENTIAL_ACCESS', message: /^claude may not use account "gh" \(its grant for kind "github" names other accounts\)\. .*account grant claude github --account gh$/};
	await assert.rejects(provider.read('gh', 'token', me), outside);
	await assert.rejects(provider.write('gh', 'token', 'ghp_' + 'y'.repeat(36), me), outside);
	await assert.rejects(provider.remove('gh', me), outside);
	assert.equal(await raw.secret('gh', 'token'), 'ghp_' + 'g'.repeat(36), 'nothing changed outside the scope');
	assert.equal(await provider.read('key1', 'key', me), KEY);
});

test('the grants file: v1 without scopes, v2 with them; scopes go with their grant; a bad scope means no grants', async () => {
	const {provider, grants} = await setup();
	await grants.allow('claude', {github: 'read'});
	assert.equal(JSON.parse(await readFile(grants.file, 'utf8')).v, 1);
	await grants.allow('claude', {github: 'read'}, {github: ['gh']});
	const v2 = JSON.parse(await readFile(grants.file, 'utf8'));
	assert.deepEqual(v2, {v: 2, grants: {claude: {github: 'read'}}, accounts: {claude: {github: ['gh']}}, seen: ['claude']});
	await grants.allow('claude', {github: 'read'});
	assert.equal(await grants.accountsOf('claude', 'github'), undefined, 'a grant without accounts covers every account again');
	await grants.allow('claude', {github: 'read'}, {github: ['gh']});
	await grants.revoke('claude', ['github']);
	await grants.allow('claude', {github: 'read'});
	assert.equal(await grants.accountsOf('claude', 'github'), undefined, 'a revoke drops the scope');
	await assert.rejects(grants.allow('claude', {github: 'read'}, {'anthropic-key': ['key1']}), /not being granted/);
	await assert.rejects(grants.allow('claude', {github: 'read'}, {github: []}), /Name 1 to 50 accounts/);
	await assert.rejects(grants.allow('claude', {github: 'read'}, {github: ['../x']}), /Invalid account name/);
	await writeFile(grants.file, JSON.stringify({v: 2, grants: {claude: {github: 'read'}}, accounts: {claude: {github: 'gh'}}}));
	await assert.rejects(provider.read('gh', 'token', caller({github: 'read'})), {code: 'CREDENTIAL_ACCESS'});
	await writeFile(grants.file, JSON.stringify({v: 3, grants: {claude: {github: 'read'}}}));
	await assert.rejects(provider.read('gh', 'token', caller({github: 'read'})), {code: 'CREDENTIAL_ACCESS'});
});

test('a scoped module cannot make an account outside its list', async () => {
	const {provider, grants} = await setup();
	await grants.allow('pin', {pin: 'write'}, {pin: ['pin-desk']});
	const me = caller({pin: 'write'}, 'pin');
	await provider.create({name: 'pin-desk', kind: 'pin'}, me);
	await assert.rejects(provider.create({name: 'pin-other', kind: 'pin'}, me), {code: 'CREDENTIAL_ACCESS', message: /may not make account "pin-other"/});
});
