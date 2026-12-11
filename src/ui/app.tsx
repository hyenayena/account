import type {UiModule} from '../../../../src/api.js';
import type {Kind} from '../kinds.js';
import type {Account} from '../store.js';
import {addWizard} from './add-wizard.js';

/** The wizard's start as the service sends it: the kinds to choose from and the names already taken. */
type WizardProps = {form: string; kinds: Kind[]; taken: string[]; assistant?: boolean};

/** The account wizard in a yena app: the console's wizard; the account is made by a call, its secrets asked after. */
const ui: UiModule = {
	views: {
		wizard: ({props, call, control}) => {
			const p = props as WizardProps;
			return addWizard(control, {
				kinds: {listSync: () => p.kinds},
				store: {
					listSync: () => p.taken.map(name => ({name})),
					add: async a => (await call('add', {form: p.form, name: a.name, kind: a.kind.name, fields: a.fields, ssh: a.ssh})) as Account,
					setSecret: () => Promise.reject(new Error('Secrets are asked after the wizard')),
				},
				...(p.assistant && {assistant: true}),
				onCreated: () => undefined,
			});
		},
	},
};

export default ui;
