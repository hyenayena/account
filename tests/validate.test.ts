import assert from 'node:assert/strict';
import {test} from 'node:test';
import {BUILTIN_KINDS} from '../src/kinds.js';
import {checkSecret, secretLeaves} from '../src/validate.js';
import {stripe} from './helpers.js';

const kind = (name: string) => BUILTIN_KINDS.find(k => k.name === name)!;
const fakeKey = 'sk-ant-api03-' + 'A1b2_-'.repeat(8);
const fakeToken = 'sk-ant-oat01-' + 'Z9y8_-'.repeat(8);

function refused(k: string, field: string, value: string, message: RegExp) {
	assert.throws(
		() => checkSecret(kind(k), field, value),
		(error: Error) => {
			assert.match(error.message, message);
			assert.ok(value.length < 8 || !error.message.includes(value), 'the value is echoed');
			return true;
		},
	);
}

test('github token: classic, OAuth and fine-grained shapes; anything else is refused without echo', () => {
	const gh = kind('github');
	for (const ok of ['ghp_' + 'a'.repeat(36), 'gho_' + 'B1'.repeat(18), 'github_pat_' + '11AB_cd'.repeat(12)]) assert.doesNotThrow(() => checkSecret(gh, 'token', ok));
	for (const bad of ['ghp_short', 'not-a-token-at-all-really', 'ghp_' + 'a'.repeat(36) + ' x', 'Bearer ghp_' + 'a'.repeat(36)]) {
		assert.throws(() => checkSecret(gh, 'token', bad), (e: Error) => e.message === 'Not a GitHub token (ghp_…, github_pat_…)' && !e.message.includes(bad));
	}
});

test('anthropic-key: sk-ant- but not a subscription token', () => {
	checkSecret(kind('anthropic-key'), 'key', fakeKey);
	refused('anthropic-key', 'key', fakeToken, /^Not an Anthropic API key \(sk-ant-…\)$/);
	refused('anthropic-key', 'key', 'sk-ant-short', /Not an Anthropic API key/);
	refused('anthropic-key', 'key', 'ghp_' + 'x'.repeat(36), /Not an Anthropic API key/);
	refused('anthropic-key', 'key', `${fakeKey} extra`, /Not an Anthropic API key/);
});

test('xai-key: xai- and a long tail', () => {
	checkSecret(kind('xai-key'), 'key', 'xai-' + 'Q7w2'.repeat(15));
	refused('xai-key', 'key', 'xai-short', /^Not an xAI API key \(xai-…\)$/);
	refused('xai-key', 'key', fakeKey, /Not an xAI API key/);
	refused('xai-key', 'key', `xai-${'a'.repeat(30)} extra`, /Not an xAI API key/);
});

test('elevenlabs-key: sk_ and a long tail, or 32 hex characters', () => {
	checkSecret(kind('elevenlabs-key'), 'key', 'sk_' + '0a1b2c'.repeat(8));
	checkSecret(kind('elevenlabs-key'), 'key', '0123456789abcdef'.repeat(2));
	refused('elevenlabs-key', 'key', 'sk_short', /^Not an ElevenLabs API key \(sk_…\)$/);
	refused('elevenlabs-key', 'key', fakeKey, /Not an ElevenLabs API key/);
	refused('elevenlabs-key', 'key', `sk_${'a'.repeat(40)} extra`, /Not an ElevenLabs API key/);
});

test('gemini-key: AQ. or AIza and a long tail', () => {
	checkSecret(kind('gemini-key'), 'key', 'AQ.Ab8' + 'Qx_7-w'.repeat(8));
	refused('gemini-key', 'key', 'AQ.short', /^Not a Gemini API key \(AQ\.…, AIza…\)$/);
	refused('gemini-key', 'key', `AQ_${'a'.repeat(50)}`, /Not a Gemini API key/);
	refused('gemini-key', 'key', `AQ.${'a'.repeat(50)} extra`, /Not a Gemini API key/);
	checkSecret(kind('gemini-key'), 'key', 'AIza' + 'Sy_7-q'.repeat(6));
	refused('gemini-key', 'key', 'AIzaShort', /^Not a Gemini API key \(AQ\.…, AIza…\)$/);
	refused('gemini-key', 'key', fakeKey, /Not a Gemini API key/);
	refused('gemini-key', 'key', `AIza${'a'.repeat(35)} extra`, /Not a Gemini API key/);
});

test('other fields: 1 to 8192 characters', () => {
	checkSecret(stripe, 'token', 'x');
	checkSecret(undefined, 'token', 'x'.repeat(8192));
	assert.throws(() => checkSecret(stripe, 'token', ''), /1 to 8192 characters/);
	assert.throws(() => checkSecret(stripe, 'token', 'x'.repeat(8193)), /1 to 8192 characters/);
});

test('secretLeaves: long string leaves of a JSON object, nothing for other values', () => {
	const access = 'a'.repeat(40);
	const refresh = 'r'.repeat(16);
	const blob = JSON.stringify({
		credentials: {claudeAiOauth: {accessToken: access, refreshToken: refresh, expiresAt: 123, scopes: ['user:inference', 'x'.repeat(20)]}},
		oauthAccount: {emailAddress: 'someone.long@example.com', displayName: 'Firstname Lastname', organizationName: "Someone's Organization"},
		short: 'abc',
	});
	assert.deepEqual(secretLeaves(blob).sort(), [access, refresh, 'x'.repeat(20)].sort());
	assert.deepEqual(secretLeaves(fakeKey), []);
	assert.deepEqual(secretLeaves('[1,2]'), []);
});

test('secretLeaves: a passphrase with spaces stays a secret, only display and organization names are skipped', () => {
	const phrase = 'correct horse battery staple';
	const blob = JSON.stringify({password: phrase, nested: {displayName: 'Another Long Name Here'}, list: ['Some Long Spaced Value']});
	assert.deepEqual(secretLeaves(blob).sort(), [phrase, 'Some Long Spaced Value'].sort());
});

test('doer checks: pairing code shape, peer record, X25519 key; values are never echoed', () => {
	const code = 'YD1-' + 'aB3-'.repeat(40);
	checkSecret(kind('doer'), 'code', code);
	refused('doer', 'code', 'YD2-' + 'x'.repeat(150), /^Not a yenadoer pairing code \(YD1-…\)$/);
	refused('doer', 'code', 'YD1-short', /pairing code/);
	refused('doer', 'code', 'YD1-' + 'a'.repeat(150) + ' ', /pairing code/);
	const peer = JSON.stringify({v: 1, pub: 'ab'.repeat(32), host: 'mac', pairedAt: '2026-12-02T10:00:00.000Z'});
	checkSecret(kind('doer'), 'peer', peer);
	for (const bad of [
		JSON.stringify({v: 2, pub: 'ab'.repeat(32), host: 'mac', pairedAt: '2026-12-02T10:00:00Z'}),
		JSON.stringify({v: 1, pub: 'AB'.repeat(32), host: 'mac', pairedAt: '2026-12-02T10:00:00Z'}),
		JSON.stringify({v: 1, pub: 'ab'.repeat(32), host: '', pairedAt: '2026-12-02T10:00:00Z'}),
		JSON.stringify({v: 1, pub: 'ab'.repeat(32), host: 'mac', pairedAt: 'yesterday'}),
		JSON.stringify({v: 1, pub: 'ab'.repeat(32), host: 'm'.repeat(1100), pairedAt: '2026-12-02T10:00:00Z'}),
		'not json at all, but long enough',
	]) {
		refused('doer', 'peer', bad, /^Not a doer peer record/);
	}
	checkSecret(kind('doer-server'), 'private', 'cd'.repeat(32));
	refused('doer-server', 'private', 'CD'.repeat(32), /^Not an X25519 private key/);
	refused('doer-server', 'private', 'cd'.repeat(31), /X25519/);
});
