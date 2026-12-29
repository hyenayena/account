import {execFile} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync, readFileSync} from 'node:fs';
import {mkdir, readdir, rm, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {writeFileAtomic} from './deps/host.js';
import {checkName, type Account} from './store.js';

export const agentDirFor = (dataDir: string, uid: number = process.getuid?.() ?? 0): string =>
	`/tmp/yena-account-${uid}-${createHash('sha256').update(dataDir).digest('hex').slice(0, 12)}`;

export type ToolResult = {code: number; stdout: string};
export type AgentRun = (file: string, args: string[], socket?: string, input?: Buffer) => Promise<ToolResult>;

const TOOL_TIMEOUT_MS = 10_000;

export const runAgentTool: AgentRun = (file, args, socket, input) =>
	new Promise(resolve => {
		const env: Record<string, string> = {PATH: process.env.PATH ?? '/usr/bin:/bin'};
		if (socket) env.SSH_AUTH_SOCK = socket;
		const child = execFile(file, args, {timeout: TOOL_TIMEOUT_MS, maxBuffer: 64 * 1024, env}, (error, stdout) => {
			const code = error ? (typeof error.code === 'number' ? error.code : -1) : 0;
			resolve({code, stdout: String(stdout)});
		});
		// quiet: the tool may end before it reads its input; its exit code tells
		child.stdin?.on('error', () => undefined);
		child.stdin?.end(input);
	});

export type Agents = {
	sync(accounts: Account[]): Promise<void>;
	socketOf(name: string): string;
};

const NO_KEYS = 1;

export function sshConfigFor(accounts: {name: string; socket: string}[]): string {
	const head = '# Written by yena (account module): a repository that uses an account signs through its ssh-agent.\n';
	return head + accounts.map(a => `Match exec "git config --get yena.account | grep -qx ${checkName(a.name)}"\n\tIdentityAgent ${a.socket}\n`).join('');
}

export function createAgents(opts: {dir: string; configFile?: string; privateKey: (name: string) => Promise<Buffer>; run?: AgentRun; kill?: (pid: number) => void}): Agents {
	const dir = opts.dir;
	const run = opts.run ?? runAgentTool;
	const kill = opts.kill ?? killAgent;
	const socketOf = (name: string) => path.join(dir, `${checkName(name)}.sock`);
	const pidOf = (name: string) => path.join(dir, `${checkName(name)}.pid`);

	async function start(name: string): Promise<void> {
		const socket = socketOf(name);
		await rm(socket, {force: true});
		const r = await run('ssh-agent', ['-s', '-a', socket]);
		if (r.code !== 0) throw new Error(`ssh-agent failed (${r.code})`);
		const pid = /SSH_AGENT_PID=(\d+)/.exec(r.stdout)?.[1];
		if (pid) await writeFile(pidOf(name), pid, {mode: 0o600});
	}

	async function ensure(account: Account): Promise<void> {
		const socket = socketOf(account.name);
		let listed = await run('ssh-add', ['-l', '-E', 'sha256'], socket);
		if (listed.code !== 0 && listed.code !== NO_KEYS) {
			await stop(account.name);
			await start(account.name);
			listed = {code: NO_KEYS, stdout: ''};
		}
		const loaded = listed.code === 0 ? listed.stdout.trim().split('\n') : [];
		if (loaded.length === 1 && account.fingerprint !== undefined && loaded[0]!.split(/\s+/)[1] === account.fingerprint) return;
		if (listed.code === 0) await run('ssh-add', ['-D'], socket);
		const key = await opts.privateKey(account.name);
		let added: ToolResult;
		try {
			added = await run('ssh-add', ['-q', '-'], socket, key);
		} finally {
			key.fill(0);
		}
		if (added.code !== 0) throw new Error(`ssh-add failed (${added.code})`);
	}

	async function stop(name: string): Promise<void> {
		let pid: number | undefined;
		try {
			pid = Number(readFileSync(pidOf(name), 'utf8').trim()) || undefined;
		} catch {
			pid = undefined;
		}
		if (pid !== undefined) kill(pid);
		await rm(socketOf(name), {force: true});
		await rm(pidOf(name), {force: true});
	}

	return {
		socketOf,
		async sync(accounts) {
			await mkdir(dir, {recursive: true, mode: 0o700});
			const st = lstatSync(dir);
			if (!st.isDirectory() || (st.mode & 0o077) !== 0) throw new Error('The ssh-agent folder is not a private directory');
			const usable = accounts.filter(a => a.publicKey !== undefined && !a.disabled);
			const left: string[] = [];
			const keep = new Set(usable.map(a => a.name));
			for (const entry of await readdir(dir)) {
				const name = entry.replace(/\.(sock|pid)$/, '');
				if (!keep.has(name) && entry !== name) await stop(name).catch(() => left.push(name));
			}
			const failed: string[] = [];
			for (const a of usable) await ensure(a).catch(() => failed.push(a.name));
			if (opts.configFile) {
				const live = usable.filter(a => !failed.includes(a.name)).map(a => ({name: a.name, socket: socketOf(a.name)}));
				await writeFileAtomic(opts.configFile, sshConfigFor(live), {mode: 0o644});
			}
			if (left.length > 0) throw new Error(`ssh-agent of ${left.length} removed account(s) could not be stopped`);
			if (failed.length > 0) throw new Error(`ssh-agent could not be started for ${failed.length} account(s)`);
		},
	};
}

function killAgent(pid: number): void {
	try {
		if (readFileSync(`/proc/${pid}/comm`, 'utf8').trim() !== 'ssh-agent') return;
		process.kill(pid);
	} catch {
		// quiet: no such process any more
	}
}
