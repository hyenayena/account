import type {Setting, SettingsTab} from '../../../../src/api.js';
import type {Account, Store} from '../store.js';
import type {OpenWizard} from './args.js';
import {fieldText} from './text.js';

export function accountsTab(store: Store, openWizard: OpenWizard): SettingsTab {
	const options = [
		{value: 'active', label: 'Active'},
		{value: 'disabled', label: 'Disabled', description: 'Its secrets and key stop working until enabled'},
		{value: 'delete', label: 'Delete', description: 'Removes the account with its secrets and key for good'},
	];
	const settingFor = (a: Account): Setting => ({
		key: `account.${a.name}`,
		label: `${a.name} · ${a.kind}`,
		...(Object.keys(a.fields).length > 0 && {description: fieldText(a)}),
		options,
		get: async () => ((await store.list()).find(x => x.name === a.name)?.disabled ? 'disabled' : 'active'),
		set: async value => {
			if (value === 'delete') await store.remove(a.name);
			else await store.setDisabled(a.name, value === 'disabled');
		},
	});
	return {
		title: 'Accounts',
		actions: [{key: 'account.add', label: 'Add account…', description: 'step by step: kind, name, fields, secrets', open: openWizard, line: 'account new'}],
		settings: store.listSync().map(settingFor),
	};
}
