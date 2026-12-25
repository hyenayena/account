import assert from 'node:assert/strict';
import {stat, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {test} from 'node:test';
import {createKinds, missingOf, parseFields, RETIRED_KINDS} from '../src/kinds.js';
import {github, tmp} from './helpers.js';

const BUILT_IN = ['github', 'anthropic-key', 'xai-key', 'gemini-key', 'elevenlabs-key', 'doer', 'doer-server', 'pin'];

test('github is built in: login, email, a secret token, an SSH key, and one of key or token', async () => {
	const [first] = await createKinds(await tmp()).list();
	assert.deepEqual(first, {
		name: 'github',
		fields: [
			{key: 'login', secret: false, required: false},
			{key: 'email', secret: false, required: false},
			{key: 'token', secret: true, required: false, check: 'github-token'},
		],
		ssh: true,
		oneOf: [['ssh', 'token']],
		builtin: true,
	});
});

test('a kind of your own with required fields and a one-of group is saved, listed and removed', async () => {
	const dir = await tmp();
	const kinds = createKinds(dir);
	const svc = await kinds.add('svc', ['user!', 'password:secret', '--one-of', 'password,apiKey', 'apiKey:secret']);
	assert.deepEqual(svc, {
		name: 'svc',
		fields: [
			{key: 'user', secret: false, required: true},
			{key: 'password', secret: true, required: false},
			{key: 'apiKey', secret: true, required: false},
		],
		ssh: false,
		oneOf: [['password', 'apiKey']],
		builtin: false,
	});
	assert.equal((await stat(path.join(dir, 'kinds.json'))).mode & 0o777, 0o600);
	assert.deepEqual(await createKinds(dir).get('svc'), svc);
	assert.deepEqual(createKinds(dir).listSync().map(k => k.name), [...BUILT_IN, 'svc']);
	await kinds.remove('svc');
	assert.deepEqual((await kinds.list()).map(k => k.name), BUILT_IN);
});

test('a kinds file of 0.2.0 (no required, no groups) still reads', async () => {
	const dir = await tmp();
	await writeFile(path.join(dir, 'kinds.json'), JSON.stringify({v: 1, kinds: [{name: 'old', fields: [{key: 'token', secret: true}]}]}));
	assert.deepEqual(await createKinds(dir).get('old'), {name: 'old', fields: [{key: 'token', secret: true, required: false}], ssh: false, oneOf: [], builtin: false});
});

test('bad kinds, fields and groups are refused', async () => {
	const kinds = createKinds(await tmp());
	await assert.rejects(kinds.add('github', ['x']), /already exists/);
	await assert.rejects(kinds.add('Bad Name', ['x']), /Invalid kind name/);
	await assert.rejects(kinds.remove('github'), /built in/);
	await assert.rejects(kinds.remove('ghost'), /Unknown kind "ghost"/);
	await assert.rejects(kinds.add('k', ['a', '--one-of', 'a']), /two or more fields/);
	await assert.rejects(kinds.add('k', ['a', '--one-of', 'a,b']), /no field "b"/);
	await assert.rejects(kinds.add('k', ['a!', 'b', '--one-of', 'a,b']), /"a" is already required/);
	await assert.rejects(kinds.add('k', ['a', 'b', '--one-of', 'a,a']), /two or more|twice/);
	await assert.rejects(kinds.add('k', ['a', '--one-of']), /needs a value/);
	await assert.rejects(kinds.add('k', ['a', '--other']), /Unknown option "--other"/);
	assert.throws(() => parseFields([]), /at least one field/);
	assert.throws(() => parseFields(['a:public']), /Invalid field "a:public"/);
	assert.throws(() => parseFields(['1a']), /Invalid field name "1a"/);
	assert.throws(() => parseFields(['a', 'a:secret']), /listed twice/);
	assert.throws(() => parseFields(['ssh']), /reserved/);
});

test('missingOf names required fields and unmet groups', () => {
	const svc = {name: 'svc', fields: parseFields(['user!', 'password:secret', 'apiKey:secret']), ssh: false, oneOf: [['password', 'apiKey']], builtin: false};
	assert.deepEqual(missingOf(svc, {fields: {}}, []), ['user', 'password|apiKey']);
	assert.deepEqual(missingOf(svc, {fields: {user: 'me'}}, ['apiKey']), []);
	assert.deepEqual(missingOf(github, {fields: {}}, []), ['ssh|token']);
	assert.deepEqual(missingOf(github, {fields: {}, publicKey: 'ssh-ed25519 AAAA'}, []), []);
	assert.deepEqual(missingOf(github, {fields: {}}, ['token']), []);
});

test('the Anthropic key kind is built in with its check; the subscription kinds are retired', async () => {
	const kinds = createKinds(await tmp());
	assert.deepEqual((await kinds.get('anthropic-key')).fields, [{key: 'key', secret: true, required: true, check: 'anthropic-key'}]);
	assert.deepEqual([...RETIRED_KINDS], ['anthropic-token', 'claude-login']);
	assert.deepEqual((await kinds.list()).map(k => k.name), ['github', 'anthropic-key', 'xai-key', 'gemini-key', 'elevenlabs-key', 'doer', 'doer-server', 'pin']);
	for (const name of RETIRED_KINDS) {
		await assert.rejects(kinds.get(name), /Unknown kind/);
		await assert.rejects(kinds.add(name, ['x']), {message: `Kind "${name}" is retired and cannot be added`});
	}
	await assert.rejects(kinds.add('anthropic-key', ['x']), /already exists/);
});

test('kinds-file entries with retired names are ignored', async () => {
	const dir = await tmp();
	await writeFile(path.join(dir, 'kinds.json'), JSON.stringify({v: 1, kinds: [{name: 'claude-login', fields: [{key: 'login', secret: true}]}, {name: 'anthropic-token', fields: [{key: 'token', secret: true}]}, {name: 'mine', fields: [{key: 'x', secret: false}]}]}));
	assert.deepEqual((await createKinds(dir).list()).map(k => k.name), ['github', 'anthropic-key', 'xai-key', 'gemini-key', 'elevenlabs-key', 'doer', 'doer-server', 'pin', 'mine']);
	assert.deepEqual(createKinds(dir).listSync().map(k => k.name), ['github', 'anthropic-key', 'xai-key', 'gemini-key', 'elevenlabs-key', 'doer', 'doer-server', 'pin', 'mine']);
});

test('the kinds file cannot shadow a built-in kind or set a check', async () => {
	const dir = await tmp();
	await writeFile(
		path.join(dir, 'kinds.json'),
		JSON.stringify({
			v: 1,
			kinds: [
				{name: 'anthropic-key', fields: [{key: 'key', secret: false}]},
				{name: 'mine', fields: [{key: 'token', secret: true, required: true, check: 'anthropic-key'}]},
			],
		}),
	);
	const kinds = createKinds(dir);
	assert.deepEqual((await kinds.get('anthropic-key')).fields[0], {key: 'key', secret: true, required: true, check: 'anthropic-key'});
	assert.deepEqual((await kinds.get('mine')).fields, [{key: 'token', secret: true, required: true}]);
	assert.throws(() => parseFields(['token:check']), /Invalid field/);
});

test('doer and doer-server are built in, user-only, with module-written fields; a kinds file cannot set those flags', async () => {
	const kinds = createKinds(await tmp());
	const doer = await kinds.get('doer');
	assert.equal(doer.userOnly, true);
	assert.equal(doer.moduleOnly, undefined);
	assert.deepEqual(doer.oneOf, [['code', 'peer']]);
	assert.equal(doer.fields.find(f => f.key === 'peer')?.writer, 'module');
	assert.equal(doer.fields.find(f => f.key === 'code')?.writer, undefined);
	const server = await kinds.get('doer-server');
	assert.equal(server.moduleOnly, true);
	assert.equal(server.fields[0]?.writer, 'module');
	const dir = await tmp();
	await writeFile(
		path.join(dir, 'kinds.json'),
		JSON.stringify({v: 1, kinds: [{name: 'sneaky', userOnly: false, moduleOnly: true, fields: [{key: 'k', secret: true, writer: 'module'}]}]}),
	);
	const sneaky = await createKinds(dir).get('sneaky');
	assert.deepEqual(sneaky, {name: 'sneaky', fields: [{key: 'k', secret: true, required: false}], ssh: false, oneOf: [], builtin: false});
});

test('pin is built in, user-only and module-only, with a module-written key', async () => {
	const kinds = createKinds(await tmp());
	const pin = await kinds.get('pin');
	assert.equal(pin.userOnly, true);
	assert.equal(pin.moduleOnly, true);
	assert.deepEqual(pin.fields, [{key: 'key', secret: true, required: true, check: 'pin-key', writer: 'module'}]);
});
