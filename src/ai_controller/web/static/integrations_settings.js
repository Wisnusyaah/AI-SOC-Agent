// Unified status and connectivity tests for configured integrations.

class IntegrationsSettingsManager {
    constructor(controller) {
        this.controller = controller;
        this.api = controller.api;
        this.integrations = [];
        this.results = new Map();
        this.bind();
    }

    bind() {
        const refresh = document.getElementById('integrations-refresh-btn');
        if (refresh) refresh.addEventListener('click', () => this.load());
        const back = document.getElementById('integration-configure-back');
        if (back) back.addEventListener('click', () => this.closeConfigure());

        const grid = document.getElementById('integrations-grid');
        if (grid) {
            grid.addEventListener('click', (event) => {
                const connection = event.target.closest('[data-integration-test]');
                const configure = event.target.closest('[data-integration-configure]');
                if (connection) this.test(connection.dataset.integrationTest, connection);
                if (configure) this.openConfigure(configure.dataset.integrationConfigure);
            });
        }
    }

    async load() {
        this.setPageState('loading', 'Checking configuration…');
        const data = await this.api.getIntegrations();
        if (!data || data.success === false) {
            this.integrations = [];
            this.render();
            this.setPageState('error', (data && (data.error || data.detail)) || 'Could not load integrations.');
            return;
        }
        this.integrations = data.integrations || [];
        this.render();
        this.updateSummary();
        this.setPageState('ready', '');
    }

    async test(id, button) {
        const integration = this.integrations.find((item) => item.id === id);
        if (!integration || !integration.configured) return;

        button.disabled = true;
        button.classList.add('is-loading');
        button.textContent = 'Testing…';
        this.results.set(id, { level: 'testing', message: 'Running connection test…' });
        this.renderResult(id);
        console.log(`[Integrations] Testing ${integration.name} (${id})`);

        const result = await this.api.testIntegration(id);
        const level = result.level || (result.ok || result.success ? 'success' : 'error');
        const message = result.message || result.error || result.detail || 'Connection test failed.';
        this.results.set(id, { level, message });
        console.log(`[Integrations] ${integration.name}: ${level} — ${message}`);

        button.disabled = false;
        button.classList.remove('is-loading');
        button.textContent = 'Test connection';
        this.renderResult(id);

        if (window.toast) {
            const toastFn = level === 'success' ? 'success' : (level === 'warning' ? 'info' : 'error');
            window.toast[toastFn](message, { key: `integration-${id}` });
        }
    }

    render() {
        const grid = document.getElementById('integrations-grid');
        if (!grid) return;
        grid.innerHTML = '';

        if (!this.integrations.length) {
            const empty = document.createElement('div');
            empty.className = 'integration-empty';
            empty.textContent = 'No integrations found.';
            grid.appendChild(empty);
            return;
        }

        this.integrations.forEach((integration) => {
            const card = document.createElement('article');
            card.className = 'integration-card';
            card.dataset.integrationId = integration.id;

            const header = document.createElement('div');
            header.className = 'integration-card-header';

            const identity = document.createElement('div');
            identity.className = 'integration-identity';
            const icon = document.createElement('span');
            icon.className = 'integration-icon';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = this.iconFor(integration.category);
            const titles = document.createElement('div');
            const name = document.createElement('h3');
            name.textContent = integration.name;
            const category = document.createElement('p');
            category.className = 'integration-category';
            category.textContent = integration.category;
            titles.append(name, category);
            identity.append(icon, titles);

            const badge = document.createElement('span');
            badge.className = `integration-state ${integration.configured ? 'is-configured' : 'is-unconfigured'}`;
            badge.textContent = integration.configured ? 'Configured' : 'Not configured';
            header.append(identity, badge);

            const description = document.createElement('p');
            description.className = 'integration-description';
            description.textContent = integration.description;

            const detail = document.createElement('p');
            detail.className = 'integration-detail';
            detail.textContent = integration.detail;
            detail.title = integration.detail;

            const result = document.createElement('div');
            result.id = this.resultId(integration.id);
            result.className = 'integration-result';
            result.setAttribute('role', 'status');
            result.setAttribute('aria-live', 'polite');

            const actions = document.createElement('div');
            actions.className = 'integration-actions';
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-secondary btn-sm';
            button.dataset.integrationTest = integration.id;
            button.textContent = 'Test connection';
            button.disabled = !integration.configured || !integration.testable;
            if (button.disabled) {
                button.title = 'Complete this integration’s configuration before testing.';
            }
            actions.appendChild(button);

            // Falcon and the threat-intel keys have a form here. The AI provider is set under AI Provider, the MCP server under MCP Server.
            const configureTarget = ['edr', 'intel'].includes(integration.id) ? integration.id : '';
            if (configureTarget) {
                const configure = document.createElement('button');
                configure.type = 'button';
                configure.className = 'btn btn-primary btn-sm';
                configure.dataset.integrationConfigure = configureTarget;
                configure.textContent = 'Configure';
                actions.appendChild(configure);
            }

            card.append(header, description, detail, result, actions);
            grid.appendChild(card);
            this.renderResult(integration.id);
        });
    }

    // -- configure panels (Falcon and threat intel) ----------------------------
    openConfigure(id) {
        const page = document.getElementById('settings-integrations-content');
        const windowEl = document.getElementById('integration-configure');
        if (!page || !windowEl) return;
        page.classList.add('is-configuring');
        windowEl.hidden = false;
        ['edr', 'intel'].forEach((key) => {
            const panel = document.getElementById(`integration-configure-${key}`);
            if (panel) panel.hidden = key !== id;
        });
        const title = document.getElementById('integration-configure-title');
        if (title) title.textContent = id === 'edr' ? 'CrowdStrike Falcon' : (id === 'intel' ? 'Threat intel (file hashes)' : 'Configure');
        if (id === 'edr') this.loadEdrForm();
        if (id === 'intel') this.loadIntelForm();
    }

    closeConfigure() {
        const page = document.getElementById('settings-integrations-content');
        const windowEl = document.getElementById('integration-configure');
        if (page) page.classList.remove('is-configuring');
        if (windowEl) windowEl.hidden = true;
        ['edr', 'intel'].forEach((key) => {
            const panel = document.getElementById(`integration-configure-${key}`);
            if (panel) panel.hidden = true;
        });
    }

    bindEdrForm() {
        const form = document.getElementById('edr-form');
        if (!form || form.dataset.bound === 'true') return;
        form.dataset.bound = 'true';
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            this.saveEdrForm();
        });
        const cloud = document.getElementById('edr-cloud');
        if (cloud) cloud.addEventListener('change', () => this.syncEdrCloud());
        // The saved values are shown masked ("abcd...wxyz"). Select them on focus so that pasting a new value
        // replaces the mask instead of being added to it (a masked value is ignored and the old one is kept).
        ['edr-client-id', 'edr-client-secret'].forEach((id) => {
            const input = document.getElementById(id);
            if (input) input.addEventListener('focus', () => input.select());
        });
    }

    syncEdrCloud() {
        const cloud = document.getElementById('edr-cloud');
        const field = document.getElementById('edr-url-field');
        if (field && cloud) field.hidden = cloud.value !== 'custom';
    }

    setEdrStatus(text, level) {
        const status = document.getElementById('edr-form-status');
        if (!status) return;
        status.hidden = !text;
        status.textContent = text || '';
        status.classList.toggle('is-error', level === 'error');
    }

    fillEdrForm(config) {
        const set = (id, value) => {
            const input = document.getElementById(id);
            if (input) input.value = value == null ? '' : value;
        };
        set('edr-cloud', config.cloud);
        set('edr-base-url', config.base_url);
        // Secrets arrive masked. Sending the masked text back keeps the saved value.
        set('edr-client-id', config.client_id);
        set('edr-client-secret', config.client_secret);
        const verify = document.getElementById('edr-verify-ssl');
        if (verify) verify.checked = config.verify_ssl !== false;
        const storage = document.getElementById('edr-storage');
        if (storage && config.storage) {
            storage.textContent = `Storage: ${config.storage.label}.`;
            storage.classList.toggle('is-warning', config.storage.mode !== 'dpapi');
        }
        this.syncEdrCloud();
    }

    async loadEdrForm() {
        this.bindEdrForm();
        this.setEdrStatus('Loading…');
        const data = await this.api.getEdrConfig();
        if (!data || data.success === false) {
            this.setEdrStatus((data && (data.error || data.detail)) || 'Could not load the Falcon settings.', 'error');
            return;
        }
        this.fillEdrForm(data.config);
        this.setEdrStatus('');
    }

    async saveEdrForm() {
        const value = (id) => ((document.getElementById(id) || {}).value || '').trim();
        const button = document.getElementById('edr-save');
        if (button) {
            button.disabled = true;
            button.textContent = 'Saving…';
        }
        this.setEdrStatus('Saving and testing the connection…');
        try {
            const result = await this.api.saveEdrConfig({
                cloud: value('edr-cloud'),
                base_url: value('edr-base-url'),
                client_id: value('edr-client-id'),
                client_secret: value('edr-client-secret'),
                verify_ssl: Boolean((document.getElementById('edr-verify-ssl') || {}).checked),
            });
            if (!result || result.success === false) {
                this.setEdrStatus((result && (result.error || result.detail)) || 'Could not save.', 'error');
                return;
            }
            this.fillEdrForm(result.config);
            const test = result.test || {};
            const ok = Boolean(test.ok || test.success);
            // A failed test message already starts with "Saved, but ...".
            this.setEdrStatus(ok ? `Saved. ${test.message || ''}`.trim() : (test.message || 'Saved, but the connection test failed.'), ok ? 'success' : 'error');
            if (window.toast) window.toast[ok ? 'success' : 'error'](test.message || 'Saved.', { key: 'integration-edr' });
            this.results.set('edr', { level: ok ? 'success' : 'error', message: test.message || '' });
            await this.load();
        } finally {
            if (button) {
                button.disabled = false;
                button.textContent = 'Save and test';
            }
        }
    }

    // -- threat-intel keys form ----------------------------------------------
    bindIntelForm() {
        const form = document.getElementById('intel-form');
        if (!form || form.dataset.bound === 'true') return;
        form.dataset.bound = 'true';
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            this.saveIntelForm();
        });
        // Saved keys are shown masked: select them on focus so a pasted key replaces the mask.
        ['intel-vt-key', 'intel-abusech-key'].forEach((id) => {
            const input = document.getElementById(id);
            if (input) input.addEventListener('focus', () => input.select());
        });
    }

    setIntelStatus(text, level) {
        const status = document.getElementById('intel-form-status');
        if (!status) return;
        status.hidden = !text;
        status.textContent = text || '';
        status.classList.toggle('is-error', level === 'error');
    }

    fillIntelForm(config) {
        const set = (id, value) => {
            const input = document.getElementById(id);
            if (input) input.value = value == null ? '' : value;
        };
        const enabled = document.getElementById('intel-enabled');
        if (enabled) enabled.checked = config.enabled !== false;
        set('intel-vt-key', config.virustotal_key);
        set('intel-abusech-key', config.abusech_key);
        set('intel-vt-rpm', config.vt_requests_per_minute);
        ['intel-clear-vt', 'intel-clear-abusech'].forEach((id) => {
            const box = document.getElementById(id);
            if (box) box.checked = false;
        });
        const storage = document.getElementById('intel-storage');
        if (storage && config.storage) {
            storage.textContent = `Storage: ${config.storage.label}.`;
            storage.classList.toggle('is-warning', config.storage.mode !== 'dpapi');
        }
    }

    async loadIntelForm() {
        this.bindIntelForm();
        this.setIntelStatus('Loading…');
        const data = await this.api.getIntelConfig();
        if (!data || data.success === false) {
            this.setIntelStatus((data && (data.error || data.detail)) || 'Could not load the threat-intel settings.', 'error');
            return;
        }
        this.fillIntelForm(data.config);
        this.setIntelStatus('');
    }

    async saveIntelForm() {
        const value = (id) => ((document.getElementById(id) || {}).value || '').trim();
        const checked = (id) => Boolean((document.getElementById(id) || {}).checked);
        const button = document.getElementById('intel-save');
        if (button) {
            button.disabled = true;
            button.textContent = 'Saving…';
        }
        this.setIntelStatus('Saving…');
        try {
            const rpm = value('intel-vt-rpm');
            const result = await this.api.saveIntelConfig({
                enabled: checked('intel-enabled'),
                virustotal_key: value('intel-vt-key'),
                abusech_key: value('intel-abusech-key'),
                vt_requests_per_minute: rpm === '' ? 4 : Number(rpm),
                clear_virustotal: checked('intel-clear-vt'),
                clear_abusech: checked('intel-clear-abusech'),
            });
            if (!result || result.success === false) {
                this.setIntelStatus((result && (result.error || result.detail)) || 'Could not save.', 'error');
                return;
            }
            this.fillIntelForm(result.config);
            this.setIntelStatus('Saved. The next alert uses these keys. Use "Test connection" on the card to check them.');
            if (window.toast) window.toast.success('Threat-intel settings saved.', { key: 'integration-intel' });
            await this.load();
        } finally {
            if (button) {
                button.disabled = false;
                button.textContent = 'Save';
            }
        }
    }

    renderResult(id) {
        const target = document.getElementById(this.resultId(id));
        if (!target) return;
        const result = this.results.get(id);
        if (!result) {
            target.className = 'integration-result';
            target.textContent = 'Not tested in this session';
            return;
        }
        target.className = `integration-result is-${result.level}`;
        target.textContent = result.message;
    }

    updateSummary() {
        const configured = this.integrations.filter((item) => item.configured).length;
        const total = this.integrations.length;
        const value = document.getElementById('integrations-summary-value');
        if (value) value.textContent = `${configured} of ${total} configured`;
    }

    setPageState(state, message) {
        const status = document.getElementById('integrations-page-status');
        if (!status) return;
        status.hidden = !message;
        status.className = `settings-status${state === 'error' ? ' is-error' : ''}`;
        status.textContent = message;
    }

    resultId(id) {
        return `integration-result-${String(id).replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    }

    iconFor(category) {
        const icons = {
            'Case management': 'CM',
            'Elastic': 'EL',
            'SIEM': 'SI',
            'Endpoint security': 'ED',
            'Threat intelligence': 'TI',
            'Asset inventory': 'NB',
            'Engineering': 'EN',
            'AI provider': 'AI',
            'Agent tools': 'MC',
        };
        return icons[category] || 'IN';
    }
}

window.IntegrationsSettingsManager = IntegrationsSettingsManager;
