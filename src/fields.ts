// The account checks a view in a yena app runs too: no node modules here (the app bundles this file).
import type {Kind} from './kinds.js';

export const NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const SSH_KEY = 'ssh';
const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const EMAIL = /^[^\s'"<>@]{1,64}@[^\s'"<>@]{1,190}$/;
const MAX_VALUE = 1024;
const CONTROL = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f]');

export function checkFields(kind: Kind, fields: Record<string, string>): Record<string, string> {
	for (const [key, value] of Object.entries(fields)) {
		const field = kind.fields.find(f => f.key === key);
		if (!field) throw new Error(`Kind "${kind.name}" has no field "${key.slice(0, 40)}" (fields: ${kind.fields.map(f => f.key).join(', ')})`);
		if (field.secret) throw new Error(`"${key}" is secret and is never typed in a command line. Enter it with: account secret <name> ${key}`);
		if (value === '' || value.length > MAX_VALUE || CONTROL.test(value)) throw new Error(`Invalid value for "${key}"`);
		if (kind.name === 'github' && key === 'login' && !LOGIN.test(value)) throw new Error('Invalid login: letters, digits and "-", at most 39 characters');
		if (key === 'email' && !EMAIL.test(value)) throw new Error('Invalid email');
	}
	return fields;
}

export function missingOf(kind: Kind, account: {fields: Record<string, string>; publicKey?: string}, secrets: string[]): string[] {
	const has = (key: string) =>
		key === SSH_KEY ? account.publicKey !== undefined : account.fields[key] !== undefined || secrets.includes(key);
	return [...kind.fields.filter(f => f.required && !has(f.key)).map(f => f.key), ...kind.oneOf.filter(g => !g.some(has)).map(g => g.join('|'))];
}
