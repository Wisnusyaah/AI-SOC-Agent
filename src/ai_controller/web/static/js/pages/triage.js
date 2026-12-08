/* Triage page: the controls that start and stop the poller and the worker, the pipeline, and the queue.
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

class TriageManager {
    constructor(controller) {
        this.controller = controller;
        this.jobs = [];
        this.summary = null;
        this.store = null;
        this.service = null; // state of the poller and worker, from /api/triage/service
        this.busy = false; // a start or stop request is in flight
        this.timer = null;
        this.bound = false;
        this.loading = false;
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
        const pollerToggle = this.el('triage-poller-toggle');
        if (pollerToggle) pollerToggle.addEventListener('click', () => this.togglePoller());
        // Taking closed alerts is for trying things out: start small, so one poll cannot queue a couple of hundred AI runs.
        const scope = this.el('triage-scope');
        if (scope) {
            scope.addEventListener('change', () => {
                const max = this.el('triage-max');
                if (max) max.value = scope.value === 'all' ? '10' : '200';
            });
        }
        const workerToggle = this.el('triage-worker-toggle');
        if (workerToggle) workerToggle.addEventListener('click', () => this.toggleWorker());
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

    // -- poller and worker controls ----------------------------------------
    async togglePoller() {
        const poller = this.service && this.service.poller;
        if (!poller || this.busy) return;
        if (poller.state === 'running') {
            await this.control('poller', 'stop');
            return;
        }
        await this.control('poller', 'start', {
            interval_seconds: Number(this.el('triage-interval').value),
            hours_back: Number(this.el('triage-hours').value),
            include_closed: this.el('triage-scope').value === 'all',
            max_alerts: Number(this.el('triage-max').value),
        });
    }

    async toggleWorker() {
        const worker = this.service && this.service.worker;
        if (!worker || this.busy) return;
        if (worker.state === 'running') {
            await this.control('worker', 'stop');
            return;
        }
        const queued = (((this.summary || {}).jobs || {}).states || {}).queued || 0;
        const question = `Mulai worker? Ada ${queued} alert dalam antrean. Setiap alert menjalankan satu analisis AI dan menggunakan token.`;
        if (queued > 0 && !window.confirm(question)) return;
        await this.control('worker', 'start', { concurrency: Number(this.el('triage-concurrency').value) });
    }

    async control(part, action, body) {
        this.busy = true;
        this.renderControls();
        try {
            const result = await this.controller.api.controlTriage(part, action, body);
            if (!result || result.success === false) {
                this.fail((result && (result.error || result.detail)) || `Could not ${action} the ${part}.`);
            } else {
                this.clearStatus();
                this.service = result;
            }
        } finally {
            this.busy = false;
            this.renderControls();
            this.load({ quiet: true });
        }
    }

    renderControls() {
        const service = this.service;
        const queued = (((this.summary || {}).jobs || {}).states || {}).queued || 0;
        const stateLabel = { running: 'Berjalan', stopping: 'Menghentikan…', stopped: 'Berhenti' };

        const apply = (part, info, settingIds) => {
            const data = (service && service[part]) || { state: 'stopped' };
            const ready = (service && service.ready && service.ready[part]) || { ok: true };
            const state = data.state || 'stopped';
            const failed = Boolean(data.error) && state === 'stopped';
            const led = this.el(`triage-${part}-led`);
            if (led) led.className = `triage-led-dot is-${failed ? 'error' : state}`;
            const stateText = this.el(`triage-${part}-state`);
            if (stateText) stateText.textContent = failed ? 'Berhenti karena error' : stateLabel[state];
            const button = this.el(`triage-${part}-toggle`);
            if (button) {
                const isRunning = state === 'running';
                button.className = `triage-switch${isRunning ? ' is-on' : ''}${state === 'stopping' ? ' is-stopping' : ''}`;
                button.replaceChildren(
                    this.node('span', 'triage-switch-track'),
                    this.node('span', 'triage-switch-label', state === 'stopping' ? 'Tunggu' : isRunning ? 'Aktif' : 'Nonaktif'),
                );
                button.setAttribute('role', 'switch');
                button.setAttribute('aria-label', `${isRunning ? 'Hentikan' : 'Mulai'} ${part}`);
                button.setAttribute('aria-checked', isRunning ? 'true' : 'false');
                button.disabled = this.busy || state === 'stopping' || !service || (state === 'stopped' && !ready.ok);
            }
            settingIds.forEach(([id, key, show]) => {
                const select = this.el(id);
                if (!select) return;
                select.disabled = state !== 'stopped';
                if (state !== 'stopped' && data[key] != null) select.value = show ? show(data[key]) : String(data[key]);
            });
            const infoEl = this.el(`triage-${part}-info`);
            if (infoEl) {
                const blocked = Boolean(service) && state === 'stopped' && !ready.ok;
                infoEl.textContent = !service ? 'Kontrol belum tersedia.' : blocked ? ready.reason : info(data, state);
                infoEl.classList.toggle('is-warning', blocked);
                infoEl.classList.toggle('is-error', failed);
            }
        };

        apply('poller', (data, state) => {
            if (data.error) return `Berhenti: ${data.error}`;
            if (state === 'stopped') return 'Tidak aktif. Belum mengambil alert dari Falcon.';
            const scope = `${data.include_closed ? ' Termasuk alert closed.' : ''} Maksimal ${data.max_alerts || 200} per poll.`;
            const last = data.last_poll;
            if (!last) return 'Menunggu polling pertama…';
            if (last.leader === false) return 'Proses lain sedang melakukan polling; poller ini menunggu.';
            if (last.error) return `Polling terakhir gagal, akan dicoba lagi: ${last.error}`;
            return `Poll terakhir ${triageWhen(data.last_poll_at)}: ${last.new} baru, ${last.duplicates} duplikat, ${last.queued} diteruskan.${scope}`;
        }, [
            ['triage-interval', 'interval_seconds'],
            ['triage-hours', 'hours_back'],
            ['triage-max', 'max_alerts'],
            ['triage-scope', 'include_closed', (value) => (value ? 'all' : 'open')],
        ]);

        apply('worker', (data, state) => {
            const counts = `Selesai ${data.processed || 0}, gagal ${data.failed || 0}.`;
            if (data.error) return `Berhenti: ${data.error}`;
            if (state === 'stopped') return 'Tidak aktif. Alert dalam antrean menunggu worker.';
            const now = (data.running || []).length;
            if (state === 'stopping') return `Menyelesaikan ${now} alert yang berjalan sebelum berhenti. ${counts}`;
            return now ? `Memproses ${now} alert. ${counts}` : `Idle, tidak ada alert dalam antrean. ${counts}`;
        }, [['triage-concurrency', 'concurrency']]);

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
        // Unused but useful to a reader: detections still not queued (no worker polling yet).
        const waiting = states.new || 0;
        if (waiting) {
            const note = this.node('p', 'page-note triage-note', `${waiting} detection tersimpan belum masuk antrean; akan diteruskan pada polling worker berikutnya.`);
            host.append(note);
        }
    }

    renderList() {
        const host = this.el('triage-table');
        if (!host) return;
        host.replaceChildren();
        const query = ((this.el('triage-filter') || {}).value || '').trim().toLowerCase();
        this.renderJobs(host, query);
    }

    renderJobs(host, query) {
        const rows = this.jobs.filter((job) => !query || [job.detection_id, job.state, job.last_error].join(' ').toLowerCase().includes(query));
        if (!this.jobs.length) {
            host.append(this.node('p', 'triage-empty', 'Belum ada triase yang menunggu atau gagal.'));
            return;
        }
        if (!rows.length) {
            host.append(this.node('p', 'triage-empty', 'Tidak ada hasil yang cocok dengan pencarian.'));
            return;
        }
        const wrap = this.node('div', 'page-table-wrap');
        const table = this.node('table', 'page-table');
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        ['Status', 'Detection', 'Percobaan', 'Sejak', 'Error terakhir'].forEach((label) => {
            const cell = this.node('th', null, label);
            cell.scope = 'col';
            headRow.append(cell);
        });
        head.append(headRow);
        const body = document.createElement('tbody');
        const stateLabels = { queued: 'Antrean', running: 'Berjalan', failed: 'Gagal', succeeded: 'Selesai' };
        rows.forEach((job) => {
            const line = this.node('tr', 'triage-job-row');
            const state = this.node('td');
            state.append(this.node('span', `triage-badge job-${job.state}`, stateLabels[job.state] || job.state));
            const id = this.node('td', 'triage-mono', job.detection_id);
            const attempts = this.node('td', 'num', `${job.attempts}/${job.max_attempts}`);
            const since = this.node('td', 'num', triageWhen(job.finished_at || job.started_at || job.created_at));
            const error = this.node('td', 'page-wrap', job.last_error || (job.state === 'queued' ? 'menunggu worker' : '—'));
            line.append(state, id, attempts, since, error);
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
