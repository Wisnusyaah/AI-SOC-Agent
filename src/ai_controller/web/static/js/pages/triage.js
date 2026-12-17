/* Triage page: runtime status for the external worker, the pipeline, and the queue.
 * The alerts and what the agent concluded about them are on the Detection page. Every value that came from
 * an alert or a model is put on the page with textContent. */

const TRIAGE_REFRESH_MS = 8000;

/* Short local time without the zone name, so the table stays narrow. */
function triageWhen(iso) {
    if (!iso) return '';
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso).replace('T', ' ');
    return date.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function triageShortId(id) {
    const text = String(id || '');
    if (text.length <= 26) return text;
    return `${text.slice(0, 10)}…${text.slice(-12)}`;
}

class TriageManager {
    constructor(controller) {
        this.controller = controller;
        this.jobs = [];
        this.stateFilter = 'all'; // all | active | failed
        this.summary = null;
        this.store = null;
        this.service = null; // persisted status reported by the separate worker process
        this.timer = null;
        this.bound = false;
        this.loading = false;
        this.controlling = new Set();
        this.savingSettings = false;
    }

    el(id) {
        return document.getElementById(id);
    }

    bind() {
        if (this.bound) return;
        this.bound = true;
        const filter = this.el('triage-filter');
        if (filter) filter.addEventListener('input', () => this.renderList());
        const refresh = this.el('triage-refresh');
        if (refresh) refresh.addEventListener('click', () => this.load());
        ['poller', 'worker'].forEach((part) => {
            const toggle = this.el(`triage-${part}-toggle`);
            if (toggle) toggle.addEventListener('click', () => this.toggleComponent(part));
        });
        [
            ['triage-interval', 'poll_interval_seconds', Number],
            ['triage-hours', 'hours_back', Number],
            ['triage-scope', 'include_closed', (value) => value === 'all'],
            ['triage-max', 'max_alerts', Number],
            ['triage-concurrency', 'concurrency', Number],
            ['triage-ngsiem-window', 'ngsiem_max_window_hours', Number],
        ].forEach(([id, key, parse]) => {
            const select = this.el(id);
            if (select) select.addEventListener('change', () => this.updateSettings({ [key]: parse(select.value) }));
        });
    }

    /* Called when the page is opened. Keeps refreshing while it is visible. */
    async load({ quiet = false } = {}) {
        this.bind();
        this.start();
        if (this.loading) return;
        this.loading = true;
        const body = this.el('triage-body');
        if (body) body.setAttribute('aria-busy', 'true');
        if (!quiet && !this.summary) this.setStatus('Memuat triase…');
        try {
            const api = this.controller.api;
            const [summary, store, service, jobs] = await Promise.all([
                api.getTriageSummary(),
                api.getDetectionStoreSummary(),
                api.getTriageService(),
                api.getTriageOpenJobs(),
            ]);
            if (!summary || summary.success === false) {
                this.fail((summary && (summary.error || summary.detail)) || 'Could not load triage.');
                return;
            }
            this.summary = summary;
            this.store = store && store.success !== false ? store : null;
            this.service = service && service.success !== false ? service : null;
            if (jobs) this.jobs = jobs;
            this.clearStatus();
            this.render();
            const stamp = this.el('triage-updated');
            if (stamp) stamp.textContent = `Diperbarui ${new Date().toLocaleTimeString()}`;
        } finally {
            this.loading = false;
            if (body) body.setAttribute('aria-busy', 'false');
        }
    }

    start() {
        if (this.timer) return;
        this.timer = setInterval(() => {
            if (document.hidden) return;
            this.load({ quiet: true });
        }, TRIAGE_REFRESH_MS);
    }

    stop() {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
    }

    // -- rendering ---------------------------------------------------------
    render() {
        this.renderControls();
        this.renderPipeline();
        this.renderList();
    }

    // -- external worker status --------------------------------------------
    renderControls() {
        const service = this.service;
        const queued = (((this.summary || {}).jobs || {}).states || {}).queued || 0;
        const stateLabel = { running: 'Berjalan', stopping: 'Menghentikan…', stopped: 'Berhenti' };

        const apply = (part, info, settingIds) => {
            const data = (service && service[part]) || { state: 'stopped' };
            const state = data.state || 'stopped';
            const failed = Boolean(data.error) && state === 'stopped';
            const controlKey = `${part}_enabled`;
            const enabled = service && service.controls && service.controls[controlKey] != null
                ? Boolean(service.controls[controlKey])
                : state === 'running' || state === 'stopping';
            const led = this.el(`triage-${part}-led`);
            if (led) led.className = `triage-led-dot is-${failed ? 'error' : state}`;
            const stateText = this.el(`triage-${part}-state`);
            if (stateText) stateText.textContent = failed ? 'Tidak aktif / perlu perhatian'
                : state === 'stopped' && enabled ? 'Service worker tidak aktif'
                    : stateLabel[state] || 'Status tidak diketahui';
            const indicator = this.el(`triage-${part}-toggle`);
            if (indicator) {
                indicator.className = `triage-switch${enabled ? ' is-on' : ''}${state === 'stopping' ? ' is-stopping' : ''}`;
                indicator.disabled = !service || !service.controls || this.controlling.has(part) || Boolean(data.disabled);
                indicator.setAttribute('aria-pressed', String(enabled));
                indicator.setAttribute('aria-label', `${enabled ? 'Nonaktifkan' : 'Aktifkan'} ${part}`);
                indicator.replaceChildren(
                    this.node('span', 'triage-switch-track'),
                    this.node('span', 'triage-switch-label', state === 'stopping' ? 'Menunggu' : enabled ? 'Aktif' : 'Nonaktif'),
                );
            }
            settingIds.forEach(([id, key, show, controlKey = key]) => {
                const select = this.el(id);
                if (!select) return;
                select.disabled = !service || !service.controls || this.savingSettings || Boolean(part === 'poller' && data.disabled);
                const current = service && service.controls && service.controls[controlKey] != null
                    ? service.controls[controlKey]
                    : data[key];
                if (current != null) {
                    const value = show ? show(current) : String(current);
                    if (!Array.from(select.options).some((option) => option.value === value)) {
                        const option = this.node('option', null, value);
                        option.value = value;
                        select.add(option);
                    }
                    select.value = value;
                }
            });
            const infoEl = this.el(`triage-${part}-info`);
            if (infoEl) {
                infoEl.textContent = !service ? 'Status worker eksternal belum tersedia.' : info(data, state);
                infoEl.classList.toggle('is-warning', failed);
                infoEl.classList.toggle('is-error', failed);
            }
        };

        apply('poller', (data, state) => {
            if (data.disabled) return 'Poller nonaktif pada konfigurasi worker.';
            if (data.error) return `Polling bermasalah: ${data.error}`;
            if (state === 'stopping') return 'Menyelesaikan polling yang sedang berjalan…';
            if (service && service.controls && !service.controls.poller_enabled) return 'Poller dimatikan dari kontrol Triage.';
            if (state === 'stopped') return 'Poller tidak aktif; periksa service worker.';
            const scope = `${data.include_closed ? ' Termasuk alert closed.' : ''} Maksimal ${data.max_alerts || 200} per poll.`;
            const last = data.last_poll;
            if (!last) return 'Menunggu polling pertama…';
            if (last.leader === false) return 'Proses lain sedang melakukan polling; poller ini menunggu.';
            if (last.error) return `Polling terakhir gagal, akan dicoba lagi: ${last.error}`;
            return `Poll terakhir ${triageWhen(data.last_poll_at)}: ${last.new} baru, ${last.duplicates} duplikat, ${last.queued} diteruskan.${scope}`;
        }, [
            ['triage-interval', 'interval_seconds', (value) => String(Number(value)), 'poll_interval_seconds'],
            ['triage-hours', 'hours_back'],
            ['triage-max', 'max_alerts'],
            ['triage-scope', 'include_closed', (value) => (value ? 'all' : 'open')],
        ]);

        apply('worker', (data, state) => {
            const counts = `Selesai ${data.processed || 0}, gagal ${data.failed || 0}.`;
            if (data.error) return `Worker tidak aktif: ${data.error}`;
            if (state === 'stopped' && service && service.controls && !service.controls.worker_enabled) {
                return 'Worker dimatikan dari kontrol Triage; job baru tetap mengantre.';
            }
            if (state === 'stopped') return 'Proses worker tidak berjalan. Jalankan ulang python app.py (atau service triage-worker di Docker).';
            const now = (data.running || []).length;
            if (state === 'stopping') return `Menyelesaikan ${now} alert yang berjalan sebelum berhenti. ${counts}`;
            return now ? `Memproses ${now} alert. ${counts}` : `Idle, tidak ada alert dalam antrean. ${counts}`;
        }, [
            ['triage-concurrency', 'concurrency'],
            ['triage-ngsiem-window', 'ngsiem_max_window_hours'],
        ]);

        const held = this.el('triage-held-note');
        if (held) {
            const workerState = service && service.worker ? service.worker.state : 'stopped';
            const show = Boolean(service) && queued > 0 && workerState === 'stopped';
            held.hidden = !show;
            held.textContent = show ? `${queued} alert menunggu di antrean. Triase berjalan setelah worker aktif.` : '';
        }

        const pipelineState = this.el('triage-pipeline-state');
        if (pipelineState) {
            const pollerActive = Boolean(service && service.poller && ['running', 'stopping'].includes(service.poller.state));
            const workerActive = Boolean(service && service.worker && ['running', 'stopping'].includes(service.worker.state));
            const activeCount = Number(pollerActive) + Number(workerActive);
            const label = !service ? 'Status tidak tersedia'
                : activeCount === 2 ? 'Pipeline aktif'
                    : pollerActive ? 'Poller aktif'
                        : workerActive ? 'Worker aktif' : 'Pipeline nonaktif';
            pipelineState.className = `triage-pipeline-status ${activeCount ? 'is-running' : service ? 'is-stopped' : 'is-unknown'}`;
            const text = pipelineState.querySelector('span:last-child');
            if (text && text.textContent !== label) text.textContent = label;
        }
    }

    async toggleComponent(part) {
        if (this.controlling.has(part)) return;
        const controls = this.service && this.service.controls;
        if (!controls) {
            this.fail('Status kontrol belum tersedia. Muat ulang halaman Triage.');
            return;
        }
        const enabled = Boolean(controls[`${part}_enabled`]);
        const action = enabled ? 'stop' : 'start';
        this.controlling.add(part);
        this.renderControls();
        try {
            const result = await this.controller.api.controlTriage(part, action);
            if (!result || result.success === false || !result.controls) {
                throw new Error((result && (result.error || result.detail)) || `Tidak dapat mengubah status ${part}.`);
            }
            this.service.controls = result.controls;
            this.renderControls();
            this.setStatus(`${part === 'poller' ? 'Poller' : 'Worker'} ${result.controls[`${part}_enabled`] ? 'diaktifkan' : 'dimatikan'}.`);
        } catch (error) {
            this.fail(error.message || `Tidak dapat mengubah status ${part}.`);
        } finally {
            this.controlling.delete(part);
            this.renderControls();
        }
    }

    async updateSettings(changes) {
        if (this.savingSettings) return;
        const controls = this.service && this.service.controls;
        if (!controls) {
            this.fail('Status pengaturan belum tersedia. Muat ulang halaman Triage.');
            return;
        }
        const settings = {
            poll_interval_seconds: Number(controls.poll_interval_seconds),
            hours_back: Number(controls.hours_back),
            include_closed: Boolean(controls.include_closed),
            max_alerts: Number(controls.max_alerts),
            concurrency: Number(controls.concurrency),
            ngsiem_max_window_hours: Number(controls.ngsiem_max_window_hours),
            ...changes,
        };
        this.savingSettings = true;
        this.renderControls();
        try {
            const result = await this.controller.api.updateTriageSettings(settings);
            if (!result || result.success === false || !result.controls) {
                throw new Error((result && (result.error || result.detail)) || 'Tidak dapat menyimpan pengaturan triase.');
            }
            this.service.controls = result.controls;
            this.renderControls();
            this.setStatus('Pengaturan disimpan; worker menerapkannya.');
        } catch (error) {
            this.fail(error.message || 'Tidak dapat menyimpan pengaturan triase.');
        } finally {
            this.savingSettings = false;
            this.renderControls();
        }
    }

    node(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = text;
        return node;
    }

    renderPipeline() {
        const host = this.el('triage-pipeline');
        if (!host) return;
        const jobs = (this.summary && this.summary.jobs && this.summary.jobs.states) || {};
        const states = (this.store && this.store.states) || {};
        const steps = [
            ['alerts', 'Alert masuk', this.store ? this.store.total : null, `${(this.store && this.store.duplicates_folded) || 0} duplikat digabung`],
            ['queued', 'Antrian', jobs.queued || 0, jobs.queued ? 'menunggu worker' : 'tidak ada yang menunggu'],
            ['running', 'Diproses', jobs.running || 0, jobs.running ? 'sedang dianalisis' : 'idle'],
            ['findings', 'Temuan', jobs.succeeded || 0, 'analisis selesai'],
            ['failed', 'Gagal', jobs.failed || 0, jobs.failed ? 'perlu diperiksa' : 'tidak ada'],
        ];
        host.replaceChildren();
        steps.forEach(([key, label, value, hint]) => {
            const card = this.node('div', `triage-step is-${key}`);
            const icon = this.node('span', 'triage-step-icon', {
                alerts: '●', queued: '▽', running: '◷', findings: '✓', failed: '!',
            }[key]);
            icon.setAttribute('aria-hidden', 'true');
            card.append(icon);
            const copy = this.node('div', 'triage-step-copy');
            card.append(this.node('span', 'triage-step-value', value == null ? '—' : String(value)));
            copy.append(this.node('span', 'triage-step-label', label));
            copy.append(this.node('span', 'triage-step-hint', hint));
            card.append(copy);
            host.append(card);
        });
        // Detections missed between ingestion and queueing are recovered by the worker scheduler.
        const waiting = states.new || 0;
        if (waiting) {
            const note = this.node('p', 'page-note triage-note', `${waiting} detection tersimpan belum masuk antrean; scheduler worker akan memulihkannya.`);
            host.append(note);
        }
    }

    openDetection(detectionId) {
        if (!detectionId || !this.controller) return;
        if (this.controller.detectionsManager) this.controller.detectionsManager.select(detectionId);
        if (this.controller.setActiveSection) this.controller.setActiveSection('detection');
    }

    renderQueueFilters() {
        const countEl = this.el('triage-queue-count');
        const total = this.jobs.length;
        if (countEl) countEl.textContent = total ? `(${total})` : '';

        const bar = this.el('triage-queue-filters');
        if (!bar) return;
        bar.replaceChildren();
        if (!total) return;

        const activeCount = this.jobs.filter((j) => j.state === 'queued' || j.state === 'running').length;
        const failedCount = this.jobs.filter((j) => j.state === 'failed').length;
        [
            ['all', `Semua (${total})`],
            ['active', `Antri / Diproses (${activeCount})`],
            ['failed', `Gagal (${failedCount})`],
        ].forEach(([id, label]) => {
            const btn = this.node('button', `triage-filter-tab${this.stateFilter === id ? ' is-active' : ''}`, label);
            btn.type = 'button';
            btn.setAttribute('aria-pressed', this.stateFilter === id ? 'true' : 'false');
            btn.addEventListener('click', () => {
                this.stateFilter = id;
                this.renderList();
            });
            bar.append(btn);
        });
    }

    renderList() {
        this.renderQueueFilters();
        const host = this.el('triage-table');
        if (!host) return;
        host.replaceChildren();
        const query = ((this.el('triage-filter') || {}).value || '').trim().toLowerCase();
        this.renderJobs(host, query);
        const footer = this.el('triage-queue-footer');
        if (footer) {
            const hasFailed = this.jobs.some((j) => j.state === 'failed');
            footer.hidden = !hasFailed;
            footer.textContent = hasFailed
                ? 'Klik Buka pada baris yang gagal untuk melihat detail alert dan menjalankan ulang triase di halaman Detection.'
                : '';
        }
    }

    renderJobs(host, query) {
        const rows = this.jobs.filter((job) => {
            if (this.stateFilter === 'active' && job.state !== 'queued' && job.state !== 'running') return false;
            if (this.stateFilter === 'failed' && job.state !== 'failed') return false;
            if (query && ![job.detection_id, job.state, job.last_error].join(' ').toLowerCase().includes(query)) return false;
            return true;
        });
        if (!this.jobs.length) {
            host.append(this.node('p', 'triage-empty', 'Belum ada triase yang menunggu atau gagal.'));
            return;
        }
        if (!rows.length) {
            host.append(this.node('p', 'triage-empty', 'Tidak ada antrian pada filter ini.'));
            return;
        }
        const wrap = this.node('div', 'page-table-wrap');
        const table = this.node('table', 'page-table');
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        ['Status', 'Detection', 'Percobaan', 'Sejak', 'Error terakhir', ''].forEach((label) => {
            const cell = this.node('th', null, label);
            cell.scope = 'col';
            headRow.append(cell);
        });
        head.append(headRow);
        const body = document.createElement('tbody');
        const stateLabels = { queued: 'Antri', running: 'Diproses', failed: 'Gagal', succeeded: 'Selesai' };
        rows.forEach((job) => {
            const line = this.node('tr', 'triage-job-row');
            const state = this.node('td');
            state.append(this.node('span', `triage-badge job-${job.state}`, stateLabels[job.state] || job.state));
            const idCell = this.node('td', 'triage-id-cell');
            const idCode = this.node('code', 'triage-mono', triageShortId(job.detection_id));
            idCode.title = job.detection_id || '';
            idCell.append(idCode);
            const attempts = this.node('td', 'num', `${job.attempts}/${job.max_attempts}`);
            const since = this.node('td', 'num', triageWhen(job.finished_at || job.started_at || job.created_at));
            const error = this.node('td', 'triage-error-cell', job.last_error || (job.state === 'queued' ? 'menunggu worker' : '—'));
            const actionCell = this.node('td', 'triage-action-cell');
            const openBtn = this.node('button', 'btn btn-secondary btn-sm', 'Buka');
            openBtn.type = 'button';
            openBtn.addEventListener('click', () => this.openDetection(job.detection_id));
            actionCell.append(openBtn);
            line.append(state, idCell, attempts, since, error, actionCell);
            body.append(line);
        });
        table.append(head, body);
        wrap.append(table);
        host.append(wrap);
    }

    // -- status ------------------------------------------------------------
    setStatus(text) {
        const status = this.el('triage-status');
        if (!status) return;
        status.hidden = false;
        status.classList.remove('is-error');
        status.textContent = text;
    }

    clearStatus() {
        const status = this.el('triage-status');
        if (!status) return;
        status.textContent = '';
        status.hidden = true;
        status.classList.remove('is-error');
    }

    fail(message) {
        const status = this.el('triage-status');
        if (!status) return;
        status.hidden = false;
        status.classList.add('is-error');
        status.textContent = message;
    }
}
