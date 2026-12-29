import type {StyledCell} from '../../../../src/api.js';
import type {Kind} from '../kinds.js';
import type {Account} from '../store.js';
import {span} from '../deps/core.js';

export const fieldText = (a: Account) =>
	Object.entries(a.fields)
		.map(([k, v]) => `${k}=${v}`)
		.join(' ');

export function stateCell(a: Account, missing: string[]): StyledCell {
	const parts = [...(a.disabled ? ['disabled'] : []), ...(missing.length > 0 ? [`incomplete: ${missing.join(', ')}`] : [])];
	return parts.flatMap((p, i) => [...(i > 0 ? [', '] : []), span(p, {tone: 'warn'})]);
}

export const kindLine = (k: Kind) => {
	const fields = k.fields.map(f => `${f.key}${f.required ? '!' : ''}${f.secret ? ' (secret)' : ''}`);
	const groups = k.oneOf.map(g => `one of ${g.join(' | ')}`);
	return `  ${k.name}${k.builtin ? ' (built in)' : ''}: ${[...fields, ...(k.ssh ? ['SSH key'] : []), ...groups].join(', ')}`;
};
