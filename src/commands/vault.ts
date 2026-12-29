import type {CommandContext, Logger, StyledCell} from '../../../../src/api.js';
import {inventory, reset, rotate} from '../migrate.js';
import {printStyled, span, table} from '../deps/core.js';
import {byAssistant, clip} from './args.js';
import type {Deps} from '../commands.js';
import type {Account, SecretsFile, SecretState} from '../store.js';
import type {Kind} from '../kinds.js';
import type {Envelope, VaultStatus} from '../vault.js';

export type VaultCommandsScope = {
	deps: Deps;
	store: {list: () => Promise<Account[]>; listSync: () => Account[]; get: (name: string) => Promise<Account>; add: (input: {name: string; kind: Kind; fields?: Record<string, string>; ssh?: boolean}, now?: number) => Promise<Account>; setFields: (name: string, kind: Kind, fields: Record<string, string>) => Promise<Account>; secretNames: (name: string) => Promise<string[]>; secretStates: (name: string) => Promise<Record<string, SecretState>>; setSecret: (name: string, field: string, value: string | undefined) => Promise<void>; secret: (name: string, field: string) => Promise<string | undefined>; allSecretValues: () => Promise<string[]>; privateKey: (name: string) => Promise<Buffer>; setDisabled: (name: string, disabled: boolean) => Promise<void>; remove: (name: string) => Promise<void>; usesKind: (kind: string) => Promise<boolean>; vault: {dir: string; encrypt: (plain: Buffer | string, aad: string) => Promise<Envelope>; decrypt: (envelope: unknown, aad: string, account: string) => Promise<Buffer>; status: () => Promise<VaultStatus>; currentKid: () => Promise<number>; beginRotation: () => Promise<number>; finishRotation: () => Promise<void>; discardUnusable: () => Promise<boolean>; redact: (text: string) => string}; dirs: {secrets: string; keys: string}; files: {secretFiles: () => Promise<string[]>; keyFiles: () => Promise<{name: string; encrypted: boolean; plain: boolean}[]>; readSecrets: (name: string) => Promise<SecretsFile>; replaceSecrets: (name: string, fields: Record<string, unknown>, expect: Map<string, string>) => Promise<void>; dropSecrets: (name: string, drop: string[]) => Promise<void>; writeEncryptedKey: (name: string, privateKey: Buffer) => Promise<void>; removePlainKey: (name: string) => Promise<void>; forgetKey: (name: string) => Promise<void>; readPlainKey: (name: string) => Promise<Buffer<ArrayBufferLike> | undefined>}};
	log: Logger;
};

/** `account vault` */
export function vaultCommands({deps, store, log}: VaultCommandsScope) {
	async function vaultCommand(args: string[], ctx: CommandContext): Promise<void> {
		const [action] = args;
		switch (action) {
			case 'status': {
				const st = await store.vault.status();
				const counts = await inventory(store);
				const key =
					st.state === 'ok'
						? st.kids.length > 1
							? span(`present (key ${st.current}, a rotation is unfinished)`, {tone: 'warn'})
							: span(`present (key ${st.current})`, {tone: 'ok'})
						: st.state === 'none'
							? span('not made yet', {tone: 'muted'})
							: span('missing or unusable', {tone: 'warn'});
				const label = (text: string) => span(text, {bold: true});
				const rows: StyledCell[][] = [
					[label('Vault key:'), key],
					[label('Encrypted:'), String(counts.encrypted)],
					...(counts.plaintext > 0 ? [[label('Not encrypted yet:'), span(`${counts.plaintext} (encrypted at the next start of yena)`, {tone: 'warn'})]] : []),
					...(counts.undecryptable > 0
						? [[label('Cannot be decrypted:'), span(`${counts.undecryptable} (restore the vault folder from a backup, or: account vault reset)`, {tone: 'error'})]]
						: []),
				];
				return printStyled(ctx, [table(rows)]);
			}
			case 'rotate': {
				if (byAssistant(ctx)) throw new Error('"account vault rotate" is only for you to run in the console, never for an assistant');
				const r = await rotate(store, log);
				deps.onSecretsChanged?.();
				return ctx.print(`✓ Vault key ${r.kid}: ${r.secrets} secret file${r.secrets === 1 ? '' : 's'} and ${r.keys} SSH key${r.keys === 1 ? '' : 's'} re-encrypted, the old key dropped`);
			}
			case 'reset': {
				if (byAssistant(ctx)) throw new Error('"account vault reset" is only for you to run in the console, never for an assistant');
				if (!ctx.dialog && (!ctx.mount || ctx.headless)) throw new Error('"account vault reset" needs the app (./yena): you confirm it by typing there');
				const counts = await inventory(store);
				let confirmed = false;
				const question = `Drop ${counts.undecryptable} entr${counts.undecryptable === 1 ? 'y' : 'ies'} that cannot be decrypted and make a new key if needed? Type reset`;
				if (ctx.dialog) confirmed = (await ctx.dialog.prompt({kind: 'typed', label: question, expect: 'reset'})) === 'reset';
				else {
					const {confirmView} = await import('../ui/confirm-view.js');
					await ctx.mount!(control => confirmView(control, question, 'reset', ok => (confirmed = ok)), {target: 'panel'});
				}
				if (!confirmed) return ctx.print('Cancelled, nothing changed');
				const r = await reset(store, log);
				deps.onSecretsChanged?.();
				return ctx.print(`✓ Vault reset: ${r.secrets} secret${r.secrets === 1 ? '' : 's'} and ${r.keys} SSH key${r.keys === 1 ? '' : 's'} dropped${r.newKey ? ', a new key made' : ''}`);
			}
			case undefined:
				if (ctx.showHelp) return ctx.showHelp(['vault']);
				throw new Error('Usage: account vault status | account vault rotate | account vault reset');
			default:
				throw new Error(`Unknown subcommand "vault ${clip(action)}". See: account vault help`);
		}
	}

	return {vaultCommand};
}
