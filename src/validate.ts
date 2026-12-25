import type {Kind} from './kinds.js';

export const MAX_SECRET = 8192;
const MIN_LEAF = 16;
const MAX_DEPTH = 8;

// Classic (ghp_), OAuth (gho_), user-to-server (ghu_), server-to-server (ghs_), refresh (ghr_) and fine-grained tokens.
const GITHUB_TOKEN = /^(?:gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,244})$/;
const ANTHROPIC_KEY = /^sk-ant-(?!oat)[A-Za-z0-9_-]{20,}$/;
const XAI_KEY = /^xai-[A-Za-z0-9_-]{20,}$/;
// AQ. keys (auth keys) are what Google AI Studio makes since May 2026; AIza ones (standard keys) still work when restricted.
const GEMINI_KEY = /^(?:AIza[0-9A-Za-z_-]{30,}|AQ\.[0-9A-Za-z._-]{20,})$/;
// sk_ keys are what ElevenLabs makes now; its first ones were 32 hex characters.
const ELEVENLABS_KEY = /^(?:sk_[0-9A-Za-z]{20,}|[0-9a-f]{32})$/;
// A shape check only: the doer module owns the pairing code format, its checksum and expiry.
const PAIRING_CODE = /^YD1-[0-9A-Za-z-]{140,600}$/;
const HEX_KEY = /^[0-9a-f]{64}$/;
const MAX_PEER = 1024;

function validPeer(value: string): boolean {
	if (value.length > MAX_PEER) return false;
	const p = parseObject(value);
	return (
		p !== undefined &&
		p['v'] === 1 &&
		typeof p['pub'] === 'string' &&
		HEX_KEY.test(p['pub']) &&
		typeof p['host'] === 'string' &&
		p['host'].length >= 1 &&
		p['host'].length <= 200 &&
		typeof p['pairedAt'] === 'string' &&
		!Number.isNaN(Date.parse(p['pairedAt']))
	);
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function parseObject(value: string): Record<string, unknown> | undefined {
	try {
		const parsed = JSON.parse(value) as unknown;
		return isObject(parsed) ? parsed : undefined;
	} catch {
		return undefined;
	}
}

export function checkSecret(kind: Kind | undefined, field: string, value: string): void {
	const check = kind?.fields.find(f => f.key === field)?.check;
	if (value === '' || value.length > MAX_SECRET) throw new Error(`A secret is 1 to ${MAX_SECRET} characters`);
	if (check === 'github-token' && !GITHUB_TOKEN.test(value)) throw new Error('Not a GitHub token (ghp_…, github_pat_…)');
	if (check === 'anthropic-key' && !ANTHROPIC_KEY.test(value)) throw new Error('Not an Anthropic API key (sk-ant-…)');
	if (check === 'xai-key' && !XAI_KEY.test(value)) throw new Error('Not an xAI API key (xai-…)');
	if (check === 'gemini-key' && !GEMINI_KEY.test(value)) throw new Error('Not a Gemini API key (AQ.…, AIza…)');
	if (check === 'elevenlabs-key' && !ELEVENLABS_KEY.test(value)) throw new Error('Not an ElevenLabs API key (sk_…)');
	if (check === 'doer-pairing-code' && !PAIRING_CODE.test(value)) throw new Error('Not a yenadoer pairing code (YD1-…)');
	if (check === 'doer-peer' && !validPeer(value)) throw new Error('Not a doer peer record ({v: 1, pub, host, pairedAt})');
	if (check === 'x25519-private' && !HEX_KEY.test(value)) throw new Error('Not an X25519 private key (64 lowercase hex characters)');
	if (check === 'pin-key' && !HEX_KEY.test(value)) throw new Error('Not a pin key (64 lowercase hex characters)');
}

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const PUBLIC_LEAF_KEYS = new Set(['displayName', 'organizationName']);

export function secretLeaves(value: string): string[] {
	const root = parseObject(value);
	if (!root) return [];
	const leaves: string[] = [];
	const walk = (v: unknown, depth: number) => {
		if (typeof v === 'string') {
			if (v.length >= MIN_LEAF && !EMAIL.test(v)) leaves.push(v);
		} else if (depth < MAX_DEPTH && typeof v === 'object' && v !== null) {
			for (const [key, child] of Object.entries(v)) {
				if (!Array.isArray(v) && PUBLIC_LEAF_KEYS.has(key)) continue;
				walk(child, depth + 1);
			}
		}
	};
	walk(root, 0);
	return leaves;
}
