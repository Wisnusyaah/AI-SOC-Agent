/* Triage page: what the agent concluded about each Falcon alert, and the controls that start and stop the
 * poller and the worker. It never changes a finding or an endpoint. Every value that came from an alert or a
 * model is put on the page with textContent. */

const TRIAGE_VERDICTS = [
    ['true_positive', 'True positive'],
    ['suspicious', 'Suspicious'],
    ['benign', 'Benign'],
    ['false_positive', 'False positive'],
    ['inconclusive', 'Inconclusive'],
];
const TRIAGE_VERDICT_LABEL = Object.fromEntries(TRIAGE_VERDICTS);
const TRIAGE_REC_LABEL = {
    investigate: 'Investigate',
    monitor: 'Monitor',
    escalate: 'Escalate',
    contain: 'Consider containing',
    close: 'Close',
    tune: 'Tune detection',
    other: 'Other',
};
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
        this.findings = [];
        this.jobs = [];
        this.summary = null;
        this.store = null;
        this.service = null; // state of the poller and worker, from /api/triage/service
        this.busy = false; // a start or stop request is in flight
        this.kind = 'all'; // all | a verdict | jobs
        this.selectedId = null;
        this.details = new Map();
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
        const bar = this.el('triage-segments');
        if (bar) {
            bar.addEventListener('click', (event) => {
                const button = event.target.closest('[data-triage-kind]');
                if (!button) return;
                this.kind = button.dataset.triageKind;
                this.selectedId = null;
                this.load({ quiet: true });
            });
        }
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
        if (!quiet && !this.summary) this.setStatus('Loading triage…');
        try {
            const api = this.controller.api;
            const wantJobs = this.kind === 'jobs';
            const [summary, store, service, findings, jobs] = await Promise.all([
                api.getTriageSummary(),
                api.getDetectionStoreSummary(),
                api.getTriageService(),
                wantJobs ? Promise.resolve(null) : api.getTriageFindings({ limit: 200 }),
                wantJobs ? api.getTriageOpenJobs() : Promise.resolve(null),
            ]);
            if (!summary || summary.success === false) {
                this.fail((summary && (summary.error || summary.detail)) || 'Could not load triage.');
                return;
            }
            this.summary = summary;
            this.store = store && store.success !== false ? store : null;
            this.service = service && service.success !== false ? service : null;
            if (findings && findings.success !== false) this.findings = findings.findings || [];
            if (jobs) this.jobs = jobs;
            this.clearStatus();
            this.render();
            const stamp = this.el('triage-updated');
            if (stamp) stamp.textContent = `Updated ${new Date().toLocaleTimeString()}`;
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
        this.renderAgreement();
        this.renderPipeline();
        this.renderBar();
        this.renderSegments();
        this.renderList();
        this.renderDetail();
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
        const question = `Start the worker? ${queued} alert(s) are waiting. Each one is a separate AI run and uses tokens.`;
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
        const stateLabel = { running: 'Running', stopping: 'Stopping…', stopped: 'Stopped' };

        const apply = (part, info, settingIds) => {
            const data = (service && service[part]) || { state: 'stopped' };
            const ready = (service && service.ready && service.ready[part]) || { ok: true };
            const state = data.state || 'stopped';
            const failed = Boolean(data.error) && state === 'stopped';
            const led = this.el(`triage-${part}-led`);
            if (led) led.className = `triage-led-dot is-${failed ? 'error' : state}`;
            const stateText = this.el(`triage-${part}-state`);
            if (stateText) stateText.textContent = failed ? 'Stopped with an error' : stateLabel[state];
            const button = this.el(`triage-${part}-toggle`);
            if (button) {
                button.textContent = state === 'running' ? `Stop ${part}` : state === 'stopping' ? 'Stopping…' : `Start ${part}`;
                button.className = state === 'running' ? 'btn btn-secondary btn-sm' : 'btn btn-primary btn-sm';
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
                infoEl.textContent = !service ? 'Controls are unavailable right now.' : blocked ? ready.reason : info(data, state);
                infoEl.classList.toggle('is-warning', blocked);
                infoEl.classList.toggle('is-error', failed);
            }
        };

        apply('poller', (data, state) => {
            if (data.error) return `Stopped: ${data.error}`;
            if (state === 'stopped') return 'Off. Nothing is pulled from Falcon.';
            const scope = `${data.include_closed ? ' Including closed alerts.' : ''} At most ${data.max_alerts || 200} per poll.`;
            const last = data.last_poll;
            if (!last) return 'Waiting for the first poll…';
            if (last.leader === false) return 'Another process (for example the command line) is polling, so this one stays idle.';
            if (last.error) return `Last poll failed, retrying: ${last.error}`;
            return `Last poll ${triageWhen(data.last_poll_at)}: ${last.new} new, ${last.duplicates} repeat(s), ${last.queued} queued.${scope}`;
        }, [
            ['triage-interval', 'interval_seconds'],
            ['triage-hours', 'hours_back'],
            ['triage-max', 'max_alerts'],
            ['triage-scope', 'include_closed', (value) => (value ? 'all' : 'open')],
        ]);

        apply('worker', (data, state) => {
            const counts = `Done ${data.processed || 0}, failed ${data.failed || 0}.`;
            if (data.error) return `Stopped: ${data.error}`;
            if (state === 'stopped') return 'Off. Queued alerts wait.';
            const now = (data.running || []).length;
            if (state === 'stopping') return `Finishing ${now} running alert(s) before it stops. ${counts}`;
            return now ? `Triaging ${now} alert(s) now. ${counts}` : `Idle, nothing queued. ${counts}`;
        }, [['triage-concurrency', 'concurrency']]);

        const held = this.el('triage-held-note');
        if (held) {
            const workerState = service && service.worker ? service.worker.state : 'stopped';
            const show = Boolean(service) && queued > 0 && workerState === 'stopped';
            held.hidden = !show;
            held.textContent = show ? `${queued} alert(s) are held in the queue. They are triaged once the worker starts.` : '';
        }
    }

    node(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = text;
        return node;
    }

    /* Only blind findings count: a model that saw the analyst's decision proves nothing by repeating it. */
    renderAgreement() {
        const line = this.el('triage-agreement');
        if (!line) return;
        const agreement = ((this.summary || {}).findings || {}).agreement || { compared: 0, agree: 0, not_compared: 0 };
        line.hidden = !agreement.compared;
        // Each alert counts once (its latest blind finding). Say how many were left out, so a model that
        // answers "inconclusive" on the hard ones does not look better than it is.
        const left = agreement.not_compared
            ? ` ${agreement.not_compared} more blind alert(s) not compared (inconclusive, or no clear analyst outcome).`
            : '';
        line.textContent = agreement.compared
            ? `Blind alerts compared with the analyst's decision: ${agreement.agree} of ${agreement.compared} agree.${left}`
            : '';
    }

    renderPipeline() {
        const host = this.el('triage-pipeline');
        if (!host) return;
        const jobs = (this.summary && this.summary.jobs && this.summary.jobs.states) || {};
        const states = (this.store && this.store.states) || {};
        const steps = [
            ['Detections', this.store ? this.store.total : null, `${(this.store && this.store.duplicates_folded) || 0} repeats folded`, ''],
            ['Queued', jobs.queued || 0, jobs.queued ? 'waiting for a worker' : 'nothing waiting', jobs.queued ? 'is-waiting' : ''],
            ['Running', jobs.running || 0, jobs.running ? 'being triaged now' : 'idle', jobs.running ? 'is-active' : ''],
            ['Findings', jobs.succeeded || 0, 'triaged', 'is-good'],
            ['Failed', jobs.failed || 0, jobs.failed ? 'ran out of attempts' : 'none', jobs.failed ? 'is-bad' : ''],
        ];
        host.replaceChildren();
        steps.forEach(([label, value, hint, tone], index) => {
            const card = this.node('div', `triage-step ${tone}`.trim());
            card.append(this.node('span', 'triage-step-value', value == null ? '—' : String(value)));
            card.append(this.node('span', 'triage-step-label', label));
            card.append(this.node('span', 'triage-step-hint', hint));
            host.append(card);
            if (index < steps.length - 1) host.append(this.node('span', 'triage-arrow', '→'));
        });
        // Unused but useful to a reader: detections still not queued (no worker polling yet).
        const waiting = states.new || 0;
        if (waiting) {
            const note = this.node('p', 'page-note triage-note', `${waiting} stored detection(s) are not queued yet. The worker queues them on its next poll.`);
            host.append(note);
        }
    }

    renderBar() {
        const host = this.el('triage-bar');
        if (!host) return;
        const verdicts = (this.summary && this.summary.findings && this.summary.findings.verdicts) || {};
        const total = Object.values(verdicts).reduce((sum, n) => sum + n, 0);
        host.replaceChildren();
        host.hidden = !total;
        if (!total) return;
        TRIAGE_VERDICTS.forEach(([id, label]) => {
            const count = verdicts[id] || 0;
            if (!count) return;
            const part = this.node('span', `triage-bar-part verdict-${id}`);
            part.style.flexGrow = String(count);
            part.title = `${label}: ${count}`;
            host.append(part);
        });
    }

    renderSegments() {
        const bar = this.el('triage-segments');
        if (!bar) return;
        const verdicts = (this.summary && this.summary.findings && this.summary.findings.verdicts) || {};
        const jobStates = (this.summary && this.summary.jobs && this.summary.jobs.states) || {};
        const total = (this.summary && this.summary.findings && this.summary.findings.total) || 0;
        const open = (jobStates.queued || 0) + (jobStates.running || 0) + (jobStates.failed || 0);
        const segments = [['all', 'All', total]]
            .concat(TRIAGE_VERDICTS.map(([id, label]) => [id, label, verdicts[id] || 0]))
            .concat([['jobs', 'Queue and failures', open]]);
        bar.replaceChildren();
        segments.forEach(([id, label, count]) => {
            const button = this.node('button', id === this.kind ? 'btn btn-primary btn-sm' : 'btn btn-secondary btn-sm');
            if (TRIAGE_VERDICT_LABEL[id]) button.append(this.node('span', `triage-dot verdict-${id}`));
            button.append(document.createTextNode(`${label} ${count}`));
            button.type = 'button';
            button.dataset.triageKind = id;
            button.setAttribute('aria-pressed', id === this.kind ? 'true' : 'false');
            bar.append(button);
        });
    }

    renderList() {
        const host = this.el('triage-table');
        if (!host) return;
        host.replaceChildren();
        const query = ((this.el('triage-filter') || {}).value || '').trim().toLowerCase();
        if (this.kind === 'jobs') {
            this.renderJobs(host, query);
            return;
        }
        const rows = this.findings.filter((item) => {
            if (this.kind !== 'all' && item.verdict !== this.kind) return false;
            if (!query) return true;
            return [item.endpoint_id, item.detection, item.summary, item.verdict, item.severity].join(' ').toLowerCase().includes(query);
        });
        if (!this.findings.length) {
            host.append(this.emptyState());
            return;
        }
        if (!rows.length) {
            host.append(this.node('p', 'page-note', 'Nothing matches this filter.'));
            return;
        }
        const wrap = this.node('div', 'page-table-wrap');
        const table = this.node('table', 'page-table triage-table');
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        ['Time', 'Verdict', 'Severity', 'Detection', 'Falcon', 'Host'].forEach((label) => {
            const cell = this.node('th', null, label);
            cell.scope = 'col';
            headRow.append(cell);
        });
        head.append(headRow);
        const body = document.createElement('tbody');
        rows.forEach((item) => body.append(this.findingRow(item)));
        table.append(head, body);
        wrap.append(table);
        host.append(wrap);
    }

    emptyState() {
        const box = this.node('div', 'triage-empty');
        box.append(this.node('strong', null, 'No findings yet'));
        box.append(this.node('p', 'page-note', 'The agent has not triaged anything. Start the worker in a terminal:'));
        box.append(this.node('code', 'triage-cmd', 'python -m src.triage.worker --once'));
        box.append(this.node('p', 'page-note', 'It polls Falcon for open endpoint alerts, triages each one with read-only tools, and the results appear here.'));
        return box;
    }

    verdictBadge(verdict) {
        return this.node('span', `triage-badge verdict-${verdict}`, TRIAGE_VERDICT_LABEL[verdict] || verdict);
    }

    severityBadge(severity) {
        const text = severity || '—';
        return this.node('span', `triage-sev sev-${String(text).toLowerCase()}`, text);
    }

    findingRow(item) {
        const line = document.createElement('tr');
        line.className = 'page-row-link' + (item.id === this.selectedId ? ' is-selected' : '');
        line.tabIndex = 0;
        line.setAttribute('role', 'link');
        line.setAttribute('aria-label', `Open finding for ${item.detection || item.detection_id}`);
        const open = () => this.select(item.id);
        line.addEventListener('click', open);
        line.addEventListener('keydown', (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                open();
            }
        });
        const when = this.node('td', 'num');
        const time = this.node('time', 'page-time', triageWhen(item.created_at));
        time.dateTime = item.created_at || '';
        when.append(time);
        const verdict = this.node('td');
        verdict.append(this.verdictBadge(item.verdict), this.node('span', 'triage-conf', item.confidence));
        if (item.agreement === 'differs') verdict.append(this.node('span', 'triage-flag', 'differs from analyst'));
        if (item.agreement === 'agree') verdict.append(this.node('span', 'triage-flag is-ok', 'agrees with analyst'));
        const severity = this.node('td');
        severity.append(this.severityBadge(item.severity));
        const what = this.node('td', 'page-wrap');
        what.append(this.node('span', 'triage-what', item.detection || item.detection_id));
        what.append(this.node('span', 'triage-summary-line', item.summary));
        // What the analyst did in Falcon (new, in_progress, reopened, closed), to compare with the verdict.
        const falcon = this.node('td', null, (item.falcon_status || '—').replace('_', ' '));
        const host = this.node('td', null, item.endpoint_id || '—');
        host.classList.add('triage-mono');
        line.append(when, verdict, severity, what, falcon, host);
        return line;
    }

    renderJobs(host, query) {
        const rows = this.jobs.filter((job) => !query || [job.detection_id, job.state, job.last_error].join(' ').toLowerCase().includes(query));
        if (!this.jobs.length) {
            host.append(this.node('p', 'page-note', 'The queue is empty and nothing has failed.'));
            return;
        }
        if (!rows.length) {
            host.append(this.node('p', 'page-note', 'Nothing matches this filter.'));
            return;
        }
        const wrap = this.node('div', 'page-table-wrap');
        const table = this.node('table', 'page-table');
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        ['State', 'Detection', 'Attempts', 'Since', 'Last error'].forEach((label) => {
            const cell = this.node('th', null, label);
            cell.scope = 'col';
            headRow.append(cell);
        });
        head.append(headRow);
        const body = document.createElement('tbody');
        rows.forEach((job) => {
            const line = document.createElement('tr');
            const state = this.node('td');
            state.append(this.node('span', `triage-badge job-${job.state}`, job.state));
            const id = this.node('td', 'triage-mono', job.detection_id);
            const attempts = this.node('td', 'num', `${job.attempts}/${job.max_attempts}`);
            const since = this.node('td', 'num', triageWhen(job.finished_at || job.started_at || job.created_at));
            const error = this.node('td', 'page-wrap', job.last_error || (job.state === 'queued' ? 'waiting for a worker' : '—'));
            line.append(state, id, attempts, since, error);
            body.append(line);
        });
        table.append(head, body);
        wrap.append(table);
        host.append(wrap);
    }

    // -- detail ------------------------------------------------------------
    async select(id) {
        this.selectedId = id;
        this.renderList();
        this.renderDetail();
        if (!this.details.has(id)) {
            const data = await this.controller.api.getTriageFinding(id);
            if (data && data.success !== false && data.finding) this.details.set(id, data.finding);
            else this.details.set(id, { error: (data && (data.error || data.detail)) || 'Could not load this finding.' });
            if (this.selectedId === id) this.renderDetail();
        }
    }

    renderDetail() {
        const host = this.el('triage-detail');
        if (!host) return;
        host.replaceChildren();
        host.classList.toggle('has-selection', Boolean(this.selectedId) && this.kind !== 'jobs');
        if (this.kind === 'jobs') return;
        if (!this.selectedId) return;
        const finding = this.details.get(this.selectedId);
        if (!finding) {
            host.append(this.node('p', 'page-note', 'Loading…'));
            return;
        }
        if (finding.error) {
            host.append(this.node('p', 'page-status is-error', finding.error));
            return;
        }
        const head = this.node('div', 'triage-detail-head');
        const badges = this.node('div', 'triage-detail-badges');
        badges.append(this.verdictBadge(finding.verdict), this.node('span', 'triage-conf', `${finding.confidence} confidence`), this.severityBadge(finding.severity));
        head.append(badges);
        head.append(this.node('h3', null, finding.detection || finding.detection_id));
        const meta = this.node('p', 'page-caption');
        const falconStatus = finding.falcon_status ? ` · Falcon status: ${String(finding.falcon_status).replace('_', ' ')}` : '';
        const resolution = finding.analyst && finding.analyst.resolution ? ` (${String(finding.analyst.resolution).replace('_', ' ')})` : '';
        meta.textContent = `Host ${finding.endpoint_id} · ${triageWhen(finding.created_at)}${falconStatus}${resolution}`;
        head.append(meta);
        const close = this.node('button', 'btn btn-secondary btn-sm triage-close', 'Close');
        close.type = 'button';
        close.addEventListener('click', () => {
            this.selectedId = null;
            this.renderList();
            this.renderDetail();
        });
        head.append(close);
        host.append(head);
        host.append(this.privacyChips(finding));
        host.append(this.triageAgainButton(finding));

        host.append(this.section('Summary', this.node('p', 'triage-text', finding.summary)));

        const evidence = this.node('ul', 'triage-list');
        (finding.evidence || []).forEach((item) => evidence.append(this.node('li', null, item)));
        host.append(this.section('Evidence', (finding.evidence || []).length ? evidence : this.node('p', 'page-note', 'None given.')));

        const recs = this.node('div', 'triage-recs');
        (finding.recommendations || []).forEach((rec) => {
            const row = this.node('div', 'triage-rec');
            row.append(this.node('span', `triage-kind kind-${rec.kind}`, TRIAGE_REC_LABEL[rec.kind] || rec.kind));
            row.append(this.node('span', 'triage-text', rec.detail));
            recs.append(row);
        });
        const recsBody = (finding.recommendations || []).length ? recs : this.node('p', 'page-note', 'No recommendations.');
        const recsSection = this.section('Recommended next steps', recsBody);
        recsSection.append(this.node('p', 'page-note triage-footnote', 'Advice for an analyst. The agent is read-only and nothing here runs automatically.'));
        host.append(recsSection);

        const calls = this.node('ol', 'triage-list triage-calls');
        (finding.tool_trace || []).forEach((call) => {
            const item = this.node('li');
            item.append(this.node('code', null, call.name || 'tool'));
            if (call.arguments) item.append(this.node('span', 'triage-args', ` ${call.arguments}`));
            calls.append(item);
        });
        host.append(this.section('What the agent looked at', (finding.tool_trace || []).length ? calls : this.node('p', 'page-note', 'No tool calls recorded.')));

        const usage = finding.usage || {};
        const tokens = usage.total_tokens != null ? `${usage.total_tokens} tokens` : null;
        const run = [finding.model, finding.provider && `via ${finding.provider}`, finding.duration_seconds != null && `${finding.duration_seconds}s`, tokens].filter(Boolean).join(' · ');
        host.append(this.node('p', 'page-note triage-run', run || 'No run details.'));

        const details = document.createElement('details');
        details.className = 'triage-answer';
        details.append(this.node('summary', null, "The model's full answer"));
        details.append(this.node('pre', null, finding.answer || ''));
        host.append(details);

        const id = this.node('p', 'page-note triage-id');
        id.append(document.createTextNode('Detection '), this.node('code', null, finding.detection_id));
        host.append(id);
    }

    /* What was done to the data the model saw, and whether it tried anything it should not. */
    privacyChips(finding) {
        const chips = this.node('div', 'triage-chips');
        const report = finding.redaction || {};
        if (finding.blind) {
            chips.append(this.node('span', 'triage-chip is-good', 'Blind: the model could not see the analyst\'s decision'));
        } else {
            chips.append(this.node('span', 'triage-chip is-warn', 'Not blind: the model could see the analyst\'s decision'));
        }
        const masked = report.emails_masked || 0;
        // Zero masked is not the same as masking being off: say so when it was off, because real addresses were sent.
        if (report.masking === false) chips.append(this.node('span', 'triage-chip is-warn', 'E-mail masking was off: addresses were sent as they are'));
        if (masked) chips.append(this.node('span', 'triage-chip', `${masked} e-mail address${masked === 1 ? '' : 'es'} masked`));
        (report.blocked_tools || []).forEach((name) => {
            chips.append(this.node('span', 'triage-chip is-bad', `Tried a tool it may not use: ${name}`));
        });
        return chips;
    }

    triageAgainButton(finding) {
        const button = this.node('button', 'btn btn-secondary btn-sm triage-again', 'Triage again');
        button.type = 'button';
        button.addEventListener('click', async () => {
            const question = 'Triage this alert again? It is one more AI run and uses tokens. The new finding is added next to this one.';
            if (!window.confirm(question)) return;
            button.disabled = true;
            const result = await this.controller.api.retriageDetection(finding.detection_id);
            button.disabled = false;
            if (!result || result.success === false) {
                this.fail((result && (result.error || result.detail)) || 'Could not queue the alert again.');
                return;
            }
            this.clearStatus();
            if (window.toast) window.toast.success('Queued. It is triaged once the worker is running.', { key: 'triage-again' });
            this.load({ quiet: true });
        });
        return button;
    }

    section(title, content) {
        const block = this.node('section', 'triage-section');
        block.append(this.node('h4', null, title), content);
        return block;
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
