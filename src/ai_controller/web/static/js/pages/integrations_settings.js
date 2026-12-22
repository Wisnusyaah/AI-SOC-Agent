// Unified status, connectivity tests, and Threat Intel / Vareon diagnostics for Settings -> Integrations.

const VAREON_EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

class IntegrationsSettingsManager {
    constructor(controller) {
        this.controller = controller;
        this.api = controller.api;
        this.integrations = [];
        this.results = new Map();
        this.lastIntelConfig = null;
        this.bind();
    }

    bind() {
        const refresh = document.getElementById('integrations-refresh-btn');
        if (refresh) refresh.addEventListener('click', () => this.load());
        const testAll = document.getElementById('integrations-test-all-btn');
        if (testAll) testAll.addEventListener('click', () => this.testAll());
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

    el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    svgIcon(category) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('aria-hidden', 'true');
        const addPath = (d) => {
            const p = document.createElementNS(ns, 'path');
            p.setAttribute('d', d);
            svg.appendChild(p);
        };
        if (category === 'Endpoint security') {
            addPath('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z');
        } else if (category === 'Threat intelligence') {
            const circle = document.createElementNS(ns, 'circle');
            circle.setAttribute('cx', '12');
            circle.setAttribute('cy', '12');
            circle.setAttribute('r', '9');
            svg.appendChild(circle);
            addPath('M12 3a14.5 14.5 0 0 0 0 18 14.5 14.5 0 0 0 0-18');
            addPath('M3 12h18');
        } else if (category === 'AI provider') {
            const rect = document.createElementNS(ns, 'rect');
            rect.setAttribute('x', '5');
            rect.setAttribute('y', '5');
            rect.setAttribute('width', '14');
            rect.setAttribute('height', '14');
            rect.setAttribute('rx', '2.5');
            svg.appendChild(rect);
            addPath('M9 9h6v6H9z');
            addPath('M9 1v4M15 1v4M9 19v4M15 19v4M19 9h4M19 15h4M1 9h4M1 15h4');
        } else {
            addPath('M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71');
            addPath('M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71');
        }
        return svg;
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

    async testAll() {
        const button = document.getElementById('integrations-test-all-btn');
        if (button) {
            button.disabled = true;
            button.textContent = 'Testing…';
        }
        try {
            const targets = this.integrations.filter((item) => item.configured && item.testable);
            await Promise.all(targets.map((item) => {
                const btn = document.querySelector(`[data-integration-test="${item.id}"]`);
                return btn ? this.test(item.id, btn) : Promise.resolve();
            }));
        } finally {
            if (button) {
                button.disabled = false;
                button.textContent = 'Test all';
            }
        }
    }

    async test(id, button) {
        const integration = this.integrations.find((item) => item.id === id);
        if (!integration || !integration.configured) return;

        button.disabled = true;
        button.classList.add('is-loading');
        button.textContent = 'Testing…';
        this.results.set(id, { level: 'testing', message: 'Running connection test…' });
        this.renderResult(id);

        const started = performance.now();
        const result = await this.api.testIntegration(id);
        const elapsed = Math.max(1, Math.round(performance.now() - started));
        const level = result.level || (result.ok || result.success ? 'success' : 'error');
        const rawMessage = result.message || result.error || result.detail || 'Connection test failed.';
        const message = `${rawMessage} (${elapsed} ms)`;
        this.results.set(id, { level, message });

        button.disabled = false;
        button.classList.remove('is-loading');
        button.textContent = 'Test connection';
        this.renderResult(id);

        if (window.toast) {
            const toastFn = level === 'success' ? 'success' : (level === 'warning' ? 'info' : 'error');
            window.toast[toastFn](rawMessage, { key: `integration-${id}` });
        }
    }

    render() {
        const grid = document.getElementById('integrations-grid');
        if (!grid) return;
        grid.replaceChildren();

        if (!this.integrations.length) {
            grid.append(this.el('div', 'integration-empty', 'No integrations found.'));
            return;
        }

        this.integrations.forEach((integration) => {
            const card = this.el('article', integration.id === 'intel' ? 'integration-card is-featured' : 'integration-card');
            card.dataset.integrationId = integration.id;

            const header = this.el('div', 'integration-card-header');
            const identity = this.el('div', 'integration-identity');
            const icon = this.el('span', 'integration-icon');
            icon.append(this.svgIcon(integration.category));

            const titles = document.createElement('div');
            titles.append(
                this.el('h3', null, integration.name),
                this.el('p', 'integration-category', integration.category),
            );
            identity.append(icon, titles);

            const badge = this.el(
                'span',
                `integration-state ${integration.configured ? 'is-configured' : 'is-unconfigured'}`,
                integration.configured ? 'Configured' : 'Not configured',
            );
            header.append(identity, badge);

            const description = this.el('p', 'integration-description', integration.description);

            const chips = this.el('div', 'integration-detail-chips');
            const parts = String(integration.detail || '')
                .split(',')
                .map((part) => part.trim())
                .filter(Boolean);
            (parts.length ? parts : ['Not configured']).forEach((part) => {
                const isVareon = /^vareon\b/i.test(part);
                const chip = this.el('span', isVareon ? 'integration-detail-chip is-vareon' : 'integration-detail-chip', part);
                chip.title = part;
                chips.append(chip);
            });

            const result = this.el('div', 'integration-result');
            result.id = this.resultId(integration.id);
            result.setAttribute('role', 'status');
            result.setAttribute('aria-live', 'polite');

            const actions = this.el('div', 'integration-actions');
            const button = this.el('button', 'btn btn-secondary btn-sm', 'Test connection');
            button.type = 'button';
            button.dataset.integrationTest = integration.id;
            button.disabled = !integration.configured || !integration.testable;
            if (button.disabled) {
                button.title = 'Complete this integration’s configuration before testing.';
            }
            actions.appendChild(button);

            // Falcon and the threat-intel keys have a form here. The AI provider is set under AI Provider, the MCP server under MCP Server.
            const configureTarget = ['edr', 'intel'].includes(integration.id) ? integration.id : '';
            if (configureTarget) {
                const label = integration.id === 'intel' ? 'Configure & Check Vareon' : 'Configure';
                const configure = this.el('button', 'btn btn-primary btn-sm', label);
                configure.type = 'button';
                configure.dataset.integrationConfigure = configureTarget;
                actions.appendChild(configure);
            }

            card.append(header, description, chips, result, actions);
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
        const subtitle = document.getElementById('integration-configure-subtitle');
        if (title) {
            title.textContent = id === 'edr'
                ? 'CrowdStrike Falcon'
                : (id === 'intel' ? 'Threat Intel & Vareon Intelligence' : 'Configure');
        }
        if (subtitle) {
            subtitle.textContent = id === 'edr'
                ? 'Read-only CrowdStrike Falcon API credentials for alerts, hosts, and bounded NGSIEM queries.'
                : (id === 'intel' ? 'Configure on-prem Vareon CTI and public hash enrichment, verify live health, and test IOC lookups.' : '');
        }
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

    // -- threat-intel keys & Vareon diagnostics form -------------------------
    bindIntelForm() {
        const form = document.getElementById('intel-form');
        if (!form || form.dataset.bound === 'true') return;
        form.dataset.bound = 'true';
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            this.saveIntelForm();
        });
        ['intel-vareon-key', 'intel-vt-key', 'intel-abusech-key'].forEach((id) => {
            const input = document.getElementById(id);
            if (input) input.addEventListener('focus', () => input.select());
        });
        const enabled = document.getElementById('intel-enabled');
        if (enabled) {
            enabled.addEventListener('change', () => this.syncIntelEnabledLabel());
        }
        ['vareon-check-btn', 'vareon-check-top-btn'].forEach((id) => {
            const btn = document.getElementById(id);
            if (btn) btn.addEventListener('click', () => this.runVareonCheck());
        });

        const lookupForm = document.getElementById('vareon-lookup-form');
        if (lookupForm) {
            lookupForm.addEventListener('submit', (event) => {
                event.preventDefault();
                this.runVareonLookup();
            });
        }
        document.querySelectorAll('[data-vareon-preset]').forEach((btn) => {
            btn.addEventListener('click', () => this.applyVareonPreset(btn.dataset.vareonPreset));
        });
    }

    syncIntelEnabledLabel() {
        const enabled = document.getElementById('intel-enabled');
        const label = document.getElementById('intel-enabled-label');
        if (enabled && label) {
            label.textContent = enabled.checked ? 'Active during triage' : 'Paused (saved keys kept)';
        }
    }

    syncIntelPills(config) {
        const setPill = (id, stateClass, label) => {
            const node = document.getElementById(id);
            if (!node) return;
            node.className = stateClass ? `intel-pill ${stateClass}` : 'intel-pill';
            if (label) {
                node.replaceChildren(this.el('i', 'intel-pill-dot'), document.createTextNode(label));
            }
        };
        const on = config.enabled !== false;
        setPill('intel-pill-vareon', on && config.vareon_set ? 'is-accent' : '');
        setPill('intel-pill-mb', on && config.abusech_set ? 'is-ok' : '');
        setPill('intel-pill-tf', on && config.abusech_set ? 'is-ok' : '');
        setPill('intel-pill-vt', on && config.virustotal_set ? 'is-ok' : '');
        setPill('vareon-config-badge', config.vareon_set ? 'is-ok' : '', config.vareon_set ? 'Configured' : 'Not set');

        const openLink = document.getElementById('intel-open-vareon');
        if (openLink) {
            const url = String(config.vareon_base_url || '').trim();
            const safe = /^https?:\/\/[^\s]+$/i.test(url);
            openLink.hidden = !safe;
            if (safe) openLink.href = url;
        }
    }

    setIntelStatus(text, level) {
        const status = document.getElementById('intel-form-status');
        if (!status) return;
        status.hidden = !text;
        status.textContent = text || '';
        status.classList.toggle('is-error', level === 'error');
    }

    fillIntelForm(config) {
        this.lastIntelConfig = config;
        const set = (id, value) => {
            const input = document.getElementById(id);
            if (input) input.value = value == null ? '' : value;
        };
        const enabled = document.getElementById('intel-enabled');
        if (enabled) enabled.checked = config.enabled !== false;
        this.syncIntelEnabledLabel();
        set('intel-vareon-url', config.vareon_base_url);
        set('intel-vareon-key', config.vareon_key);
        set('intel-vareon-client-id', config.vareon_client_id || 'default');
        const verifySsl = document.getElementById('intel-vareon-verify-ssl');
        if (verifySsl) verifySsl.checked = Boolean(config.vareon_verify_ssl);
        set('intel-vt-key', config.virustotal_key);
        set('intel-abusech-key', config.abusech_key);
        set('intel-vt-rpm', config.vt_requests_per_minute);
        ['intel-clear-vareon', 'intel-clear-vt', 'intel-clear-abusech'].forEach((id) => {
            const box = document.getElementById(id);
            if (box) box.checked = false;
        });
        const storage = document.getElementById('intel-storage');
        if (storage && config.storage) {
            storage.textContent = `Storage: ${config.storage.label}.`;
            storage.classList.toggle('is-warning', config.storage.mode !== 'dpapi');
        }
        this.syncIntelPills(config);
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
        if (data.config && data.config.vareon_set) {
            this.runVareonCheck({ quiet: true });
        } else {
            this.renderVareonCheck({
                ok: false,
                configured: false,
                message: 'Vareon Intelligence is not configured yet. Enter your Server URL and read-only PAT, then save.',
                summary: {},
                probes: [],
            });
        }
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
                vareon_base_url: value('intel-vareon-url'),
                vareon_key: value('intel-vareon-key'),
                vareon_verify_ssl: checked('intel-vareon-verify-ssl'),
                vareon_client_id: value('intel-vareon-client-id') || 'default',
                clear_vareon: checked('intel-clear-vareon'),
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
            this.setIntelStatus('Saved. New settings apply on the next alert.');
            if (window.toast) window.toast.success('Threat-intel settings saved.', { key: 'integration-intel' });
            await this.load();
            if (result.config && result.config.vareon_set) {
                this.runVareonCheck({ quiet: true });
            }
        } finally {
            if (button) {
                button.disabled = false;
                button.textContent = 'Save';
            }
        }
    }

    async runVareonCheck({ quiet = false } = {}) {
        const buttons = ['vareon-check-btn', 'vareon-check-top-btn']
            .map((id) => document.getElementById(id))
            .filter(Boolean);
        buttons.forEach((btn) => { btn.disabled = true; });
        const banner = document.getElementById('vareon-health-banner');
        const msg = document.getElementById('vareon-health-msg');
        const ms = document.getElementById('vareon-health-ms');
        if (banner) banner.className = 'vareon-banner is-loading';
        if (msg) msg.textContent = 'Probing Vareon endpoints (/api/iocs, /api/articles, /api/mitre/d3fend)…';
        if (ms) ms.textContent = '…';
        try {
            const data = await this.api.checkVareon();
            this.renderVareonCheck(data);
            if (!quiet && window.toast) {
                window.toast[data && data.ok ? 'success' : 'error'](
                    (data && data.message) || 'Vareon check failed.',
                    { key: 'vareon-check' },
                );
            }
        } finally {
            buttons.forEach((btn) => { btn.disabled = false; });
        }
    }

    renderVareonCheck(data) {
        const banner = document.getElementById('vareon-health-banner');
        const msg = document.getElementById('vareon-health-msg');
        const ms = document.getElementById('vareon-health-ms');
        const ok = Boolean(data && data.ok);
        const configured = data && data.configured !== false;
        if (banner) {
            banner.className = !configured
                ? 'vareon-banner'
                : (ok ? 'vareon-banner is-ok' : 'vareon-banner is-error');
        }
        if (msg) msg.textContent = (data && data.message) || 'Could not reach Vareon Intelligence.';
        if (ms) ms.textContent = data && data.latency_ms != null ? `${data.latency_ms} ms` : '—';

        const summary = (data && data.summary) || {};
        const setText = (id, text) => {
            const node = document.getElementById(id);
            if (node) node.textContent = text;
        };
        const fmtNum = (val) => (typeof val === 'number' ? val.toLocaleString() : '—');
        setText('vareon-kpi-iocs', fmtNum(summary.total_iocs));
        setText('vareon-kpi-articles', fmtNum(summary.total_articles));
        setText('vareon-kpi-latency', data && data.latency_ms != null ? `${data.latency_ms} ms` : '—');
        setText('vareon-kpi-host', (data && data.host) || 'On-prem server');
        setText('vareon-kpi-cache', fmtNum(summary.cache_total));
        if (typeof summary.cache_hits === 'number') {
            const misses = typeof summary.cache_not_found === 'number' ? summary.cache_not_found : 0;
            setText('vareon-kpi-cache-sub', `${summary.cache_hits} hits · ${misses} miss`);
        } else {
            setText('vareon-kpi-cache-sub', 'cti_lookups');
        }

        const list = document.getElementById('vareon-probe-list');
        if (!list) return;
        list.replaceChildren();
        const probes = Array.isArray(data && data.probes) ? data.probes : [];
        probes.forEach((probe) => {
            const row = this.el('li', 'vareon-probe-row');
            const left = this.el('div', 'vareon-probe-left');
            left.append(
                this.el('span', 'vareon-probe-name', probe.name || probe.id),
                this.el('span', 'vareon-probe-path', probe.endpoint || ''),
            );
            const right = this.el('div', 'vareon-probe-right');
            const detailText = [
                probe.detail || '',
                probe.latency_ms != null ? `${probe.latency_ms} ms` : '',
            ].filter(Boolean).join(' · ');
            if (detailText) right.append(this.el('span', 'vareon-probe-detail', detailText));
            const pillClass = probe.ok
                ? 'intel-pill is-ok'
                : (probe.id === 'mcp' ? 'intel-pill' : 'intel-pill is-err');
            const pill = this.el('span', pillClass);
            pill.append(this.el('i', 'intel-pill-dot'), document.createTextNode(probe.status || (probe.ok ? 'OK' : 'Error')));
            right.append(pill);
            row.append(left, right);
            list.append(row);
        });
    }

    applyVareonPreset(preset) {
        const typeEl = document.getElementById('vareon-lookup-type');
        const valEl = document.getElementById('vareon-lookup-value');
        if (preset === 'sample') {
            if (typeEl) typeEl.value = 'auto';
            if (valEl) valEl.value = '';
            this.runVareonLookup({ iocType: 'sample', value: '' });
            return;
        }
        if (preset === 'eicar') {
            if (typeEl) typeEl.value = 'sha256';
            if (valEl) valEl.value = VAREON_EICAR_SHA256;
            this.runVareonLookup();
            return;
        }
        if (preset === 'd3fend') {
            if (typeEl) typeEl.value = 'technique';
            if (valEl) valEl.value = 'T1059.001';
            this.runVareonLookup();
            return;
        }
        if (preset === 'cve') {
            if (typeEl) typeEl.value = 'cve';
            if (valEl) valEl.value = 'CVE-2024-3400';
            this.runVareonLookup();
            return;
        }
        if (preset === 'entity') {
            if (typeEl) typeEl.value = 'entity';
            if (valEl) valEl.value = 'APT28';
            this.runVareonLookup();
        }
    }

    async runVareonLookup(override) {
        const typeEl = document.getElementById('vareon-lookup-type');
        const valEl = document.getElementById('vareon-lookup-value');
        const btn = document.getElementById('vareon-lookup-btn');
        const out = document.getElementById('vareon-lookup-result');
        const iocType = (override && override.iocType) || (typeEl ? typeEl.value : 'auto');
        const value = override && override.value !== undefined ? override.value : (valEl ? valEl.value.trim() : '');

        if (iocType !== 'sample' && !value) {
            if (out) {
                out.replaceChildren(this.el('p', 'settings-help', 'Enter a SHA-256, MD5, IP, domain, URL, CVE ID, or ATT&CK technique ID first.'));
            }
            return;
        }
        if (btn) {
            btn.disabled = true;
            btn.textContent = 'Checking…';
        }
        if (out) {
            out.replaceChildren(this.el('p', 'settings-help', 'Querying Vareon Intelligence…'));
        }
        try {
            const res = await this.api.lookupVareon(iocType, value);
            if (iocType === 'sample' && res && res.value) {
                if (valEl) valEl.value = res.value;
                if (typeEl && res.ioc_type) {
                    const known = Array.from(typeEl.options).some((opt) => opt.value === res.ioc_type);
                    typeEl.value = known ? res.ioc_type : 'auto';
                }
            }
            this.renderVareonLookup(res);
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.textContent = 'Check';
            }
        }
    }

    renderVareonLookup(res) {
        const out = document.getElementById('vareon-lookup-result');
        if (!out) return;
        out.replaceChildren();
        if (!res || res.success === false) {
            out.append(this.el('p', 'settings-status is-error', (res && (res.summary || res.error)) || 'Lookup failed.'));
            return;
        }

        const head = this.el('div', 'vareon-lookup-head');
        const label = `${String(res.ioc_type || 'ioc').toUpperCase()}${res.value ? ` · ${res.value}` : ''}`;
        head.append(this.el('span', 'vareon-lookup-val', label));

        const meta = this.el('div', 'vareon-lookup-meta');
        if (res.latency_ms != null) meta.append(this.el('span', 'vareon-probe-detail', `${res.latency_ms} ms`));
        const status = String(res.status || '');
        let badgeClass = 'intel-pill';
        let badgeText = status || 'Unknown';
        if (status === 'error') {
            badgeClass = 'intel-pill is-err';
            badgeText = 'Error';
        } else if (status === 'clean' && res.details && res.details.state === 'allowlisted') {
            badgeClass = 'intel-pill is-ok';
            badgeText = 'Allowlisted in Vareon';
        } else if (status === 'clean') {
            badgeClass = 'intel-pill is-ok';
            badgeText = 'Clean';
        } else if (status === 'found') {
            if (res.ioc_type === 'technique') {
                badgeClass = 'intel-pill is-ok';
                badgeText = 'D3FEND mapped';
            } else if (res.ioc_type === 'cve') {
                badgeClass = 'intel-pill is-warn';
                badgeText = 'CVE found';
            } else if (res.ioc_type === 'entity') {
                badgeClass = 'intel-pill is-accent';
                badgeText = 'Knowledge match';
            } else {
                badgeClass = 'intel-pill is-err';
                badgeText = 'Found in Vareon';
            }
        } else if (status === 'not_found') {
            badgeText = 'Not found';
        }
        const badge = this.el('span', badgeClass);
        badge.append(this.el('i', 'intel-pill-dot'), document.createTextNode(badgeText));
        meta.append(badge);
        head.append(meta);
        out.append(head);

        out.append(this.el('p', 'vareon-lookup-summary', res.summary || ''));

        const details = res.details || {};
        const rows = [];
        if (res.endpoint) rows.push(['Endpoint', res.endpoint]);
        if (details.actionability_label || details.recommended_action) {
            const act = [details.actionability_label, details.recommended_action && `Recommended: ${details.recommended_action}`].filter(Boolean).join(' · ');
            rows.push(['Actionability', act]);
        }
        if (Array.isArray(details.threat_actors) && details.threat_actors.length) {
            rows.push(['Threat Actors', details.threat_actors.join(', ')]);
        }
        if (Array.isArray(details.tags) && details.tags.length) {
            rows.push(['Tags', details.tags.join(', ')]);
        }
        if (Array.isArray(details.providers) && details.providers.length) {
            const pText = details.providers
                .map((p) => `${p.name} ${p.verdict}${p.score != null ? ` (${p.score})` : ''}`)
                .join(' · ');
            rows.push(['Enrichment', pText]);
        }
        if (Array.isArray(details.sources) && details.sources.length) {
            const sText = details.sources
                .map((s) => [s.source_name, s.context].filter(Boolean).join(' — '))
                .filter(Boolean)
                .join(' | ');
            if (sText) rows.push(['CTI Articles', sText]);
        }
        if (Array.isArray(details.countermeasures) && details.countermeasures.length) {
            const cText = details.countermeasures
                .map((c) => [c.id, c.name].filter(Boolean).join(' '))
                .filter(Boolean)
                .join(', ');
            if (cText) rows.push(['Countermeasures', cText]);
        }
        if (res.ioc_type === 'cve' && res.found) {
            const metaCve = [
                details.severity,
                details.cvss != null ? `CVSS ${details.cvss}` : '',
                details.epss != null ? `EPSS ${details.epss}` : '',
                details.cisa_kev ? 'CISA KEV' : '',
                details.monitored ? 'In techstack' : '',
            ].filter(Boolean).join(' · ');
            if (metaCve) rows.push(['Risk metadata', metaCve]);
        }
        if (res.ioc_type === 'entity') {
            const ent = details.entity;
            if (ent) {
                if (ent.description) rows.push(['Entity profile', ent.description]);
                if (Array.isArray(ent.aliases) && ent.aliases.length) rows.push(['Aliases', ent.aliases.join(', ')]);
            }
            if (Array.isArray(details.linked_cves) && details.linked_cves.length) {
                rows.push(['Linked CVEs', details.linked_cves.join(', ')]);
            }
            if (Array.isArray(details.articles) && details.articles.length) {
                const aText = details.articles
                    .map((a) => [a.posted_on, a.source, a.title].filter(Boolean).join(' · '))
                    .join(' | ');
                rows.push(['Related articles', aText]);
            }
        }
        if (details.first_seen || details.last_seen) {
            rows.push(['Seen window', [details.first_seen, details.last_seen].filter(Boolean).join(' → ')]);
        }

        if (rows.length) {
            const dl = this.el('dl', 'vareon-lookup-kv');
            rows.forEach(([key, val]) => {
                dl.append(this.el('dt', null, key), this.el('dd', null, val));
            });
            out.append(dl);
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
