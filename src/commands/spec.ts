import type {Subcommand} from '../../../../src/api.js';
import {DEFAULT_KIND} from '../kinds.js';

/** The help of the account command: the subcommands with their arguments. */
export const NAME = {name: 'name', description: 'The account'};

export const MODULE = {name: 'module', description: 'An installed module'};

export const DIR = {name: 'dir', description: 'A directory in the repository (default: the current one)'};

export const FIELD_OPTION = {name: '--<field>', value: '<value>', description: 'A public field of the kind (one word)', repeatable: true};

export const subcommands: Subcommand[] = [
	{name: 'new', usage: 'account new', description: 'Add an account step by step (also in settings → Accounts)', agent: 'confirm'},
	{
		name: 'list',
		aliases: ['ls'],
		usage: 'account list [kind]',
		description: 'Show the accounts',
		args: [{name: 'kind', description: 'Only accounts of this kind'}],
		agent: 'safe',
	},
	{name: 'show', usage: 'account show <name>', description: 'Public fields, which secrets are set, the SSH key fingerprint', args: [NAME], agent: 'safe'},
	{name: 'fields', usage: 'account fields <name>', description: 'Every field of the account kind: filled in or empty (no values)', args: [NAME], agent: 'safe'},
	{
		name: 'add',
		usage: 'account add <name> [--kind <kind>] [--<field> <value>]… [--no-ssh]',
		description: 'Create an account',
		args: [{name: 'name', description: 'Name of the new account'}],
		options: [
			{name: '--kind', value: '<kind>', description: `Kind of the account (default ${DEFAULT_KIND}); see account kinds`},
			FIELD_OPTION,
			{name: '--no-ssh', description: `No SSH key for a ${DEFAULT_KIND} account`},
		],
		notes: [`A ${DEFAULT_KIND} account gets a new SSH key unless --no-ssh`, 'Secrets are entered afterwards: account secret <name> <field>'],
		agent: 'confirm',
	},
	{
		name: 'set',
		usage: 'account set <name> [--<field> <value>]…',
		description: 'Change public fields of an account',
		args: [NAME],
		options: [FIELD_OPTION],
		notes: ['At least one field'],
		agent: 'confirm',
	},
	{
		name: 'secret',
		usage: 'account secret <name> <field> [--clear]',
		description: 'Enter a secret in a hidden input (never on the command line), or clear it',
		args: [NAME, {name: 'field', description: 'A secret field of the kind'}],
		options: [{name: '--clear', description: 'Remove the secret instead'}],
		agent: 'confirm',
	},
	{name: 'kinds', usage: 'account kinds', description: 'Show the kinds of accounts and their fields', agent: 'safe'},
	{
		name: 'kind',
		usage: 'account kind <subcommand>',
		description: 'Define your own kinds of accounts, or remove them',
		args: [{name: 'subcommand', description: 'add or remove'}],
		agent: 'confirm',
		subcommands: [
			{
				name: 'add',
				usage: 'account kind add <kind> <field>… [--one-of <a,b>]…',
				description: 'Define a kind with its fields',
				args: [
					{name: 'kind', description: 'Name of the new kind'},
					{name: 'field', description: 'A field: <name>, <name>:secret, with a trailing ! when required'},
				],
				options: [{name: '--one-of', value: '<a,b>', description: 'At least one of these fields must be set', repeatable: true}],
				notes: [
					':secret marks a secret field: entered in a hidden input, never shown',
					'A trailing ! marks a required field',
					'Example: account kind add stripe accountId! token:secret!',
				],
				agent: 'confirm',
			},
			{
				name: 'remove',
				aliases: ['rm'],
				usage: 'account kind remove <kind>',
				description: 'Remove a kind that no account uses',
				args: [{name: 'kind', description: 'The kind'}],
				agent: 'confirm',
			},
		],
	},
	{name: 'key', usage: 'account key <name>', description: 'Print the public SSH key of an account', args: [NAME], agent: 'safe'},
	{
		name: 'use',
		usage: 'account use <name> [dir]',
		description: 'Make git in a repository push, pull and commit as the account',
		args: [NAME, DIR],
		agent: 'confirm',
	},
	{name: 'unuse', usage: 'account unuse [dir]', description: 'Stop using an account in a repository', args: [DIR], agent: 'confirm'},
	{name: 'which', usage: 'account which [dir]', description: 'Show which account a repository uses', args: [DIR], agent: 'safe'},
	{name: 'disable', usage: 'account disable <name>', description: 'Stop the account working anywhere', args: [NAME], agent: 'confirm'},
	{name: 'enable', usage: 'account enable <name>', description: 'Let a disabled account work again', args: [NAME], agent: 'confirm'},
	{name: 'remove', aliases: ['rm'], usage: 'account remove <name>', description: 'Delete an account with its secrets and key', args: [NAME], agent: 'confirm'},
	{
		name: 'grants',
		usage: 'account grants',
		description: 'Which modules may use which kinds of credentials',
		notes: ['One line per installed module that declares credentials in its yena.json'],
		agent: 'safe',
	},
	{
		name: 'grant',
		usage: 'account grant <module> [kind]… [--account <name>]…',
		description: 'Let a module use the credentials it declares',
		args: [MODULE, {name: 'kind', description: 'A declared kind (default: every declared kind)'}],
		options: [{name: '--account', value: '<name>', description: 'Only this account of the kinds (repeat for more; default: all of them)', repeatable: true}],
		notes: [
			'The module gets the access its yena.json declares: read, or write (also create and remove)',
			'With --account the module sees and uses only those accounts; a grant without it covers every account of the kinds',
			'Only you can run it, never an assistant',
		],
		agent: 'deny',
	},
	{
		name: 'revoke',
		usage: 'account revoke <module> [kind]…',
		description: 'Take credential access away from a module',
		args: [MODULE, {name: 'kind', description: 'A granted kind (default: all of them)'}],
		notes: ['Only you can run it, never an assistant'],
		agent: 'deny',
	},
	{
		name: 'vault',
		usage: 'account vault <subcommand>',
		description: 'The key that encrypts the stored secrets',
		args: [{name: 'subcommand', description: 'status, rotate or reset'}],
		agent: 'confirm',
		subcommands: [
			{name: 'status', usage: 'account vault status', description: 'Whether the key is there and how many entries it encrypts', agent: 'safe'},
			{
				name: 'rotate',
				usage: 'account vault rotate',
				description: 'Encrypt everything under a new key and drop the old one',
				notes: ['Resumes when run again after an interruption; the old key goes only when all succeeded'],
				agent: 'deny',
			},
			{
				name: 'reset',
				usage: 'account vault reset',
				description: 'Drop the secrets that cannot be decrypted; make a new key if needed',
				notes: ['Asks you to type reset; what can be decrypted stays', 'For a lost key: restore the vault folder from a backup first if you can'],
				agent: 'deny',
			},
		],
	},
];

export const USAGE = 'account <subcommand>';
