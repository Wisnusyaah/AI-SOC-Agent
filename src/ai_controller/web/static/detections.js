/* Detection page: every alert Falcon reported, with what Falcon, the pipeline and the agent say about it.
 * It only reads. The one write is "Triage again", which queues one more AI run. Every value that came from an
 * alert or a model is put on the page with textContent. */

const DET_VERDICTS = [
    ['true_positive', 'True positive'],
    ['suspicious', 'Suspicious'],
    ['benign', 'Benign'],
    ['false_positive', 'False positive'],
    ['inconclusive', 'Inconclusive'],
];
const DET_VERDICT_LABEL = Object.fromEntries(DET_VERDICTS);
const DET_REC_LABEL = {
    investigate: 'Investigate',
    monitor: 'Monitor',
    escalate: 'Escalate',
    contain: 'Consider containing',
    close: 'Close',
    tune: 'Tune detection',
    other: 'Other',
};
const DET_REC_LABEL_ID = {
    investigate: 'Selidiki',
    monitor: 'Pantau',
    escalate: 'Eskalasi',
    contain: 'Pertimbangkan isolasi',
    close: 'Tutup',
    tune: 'Sesuaikan rule',
    other: 'Lainnya',
};
const DET_CHECK_STATE = {
    counted: ['✓', 'terbukti'],
    unverified: ['!', 'kutipan tidak ditemukan'],
    unknown: ['–', 'tidak ada data'],
};
const DET_PERCENT_HELP = 'Persentase menghitung cek yang kutipan buktinya ditemukan di data. Itu bukan jaminan verdictnya benar.';
const DET_PAGE_SIZE = 50;
const DET_REFRESH_MS = 8000;
const DET_SEARCH_DELAY_MS = 300;

/* Short local time without the zone name, so the table stays narrow. */
function detWhen(iso) {
    if (!iso) return '';
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso).replace('T', ' ');
    return date.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function detWords(value) {
    return String(value || '').replace(/_/g, ' ');
}

/* Findings with checks carry a percentage computed from quotes; older ones only a word from the model. */
function detConfidence(finding) {
    if (finding.percent != null) return `Keyakinan ${finding.percent}% (${finding.checks_answered} dari ${finding.checks_total} cek)`;
    return `${finding.confidence} confidence`;
}

class DetectionsManager {
    constructor(controller) {
        this.controller = controller;
        this.filter = 'all'; // all | untriaged | a verdict
        this.query = '';
        this.rows = [];
        this.total = 0;
        this.counts = null;
        this.agreement = null;
        this.selectedId = null;
        this.detail = null; // the detail of the selected row, or { error }
        this.timer = null;
        this.searchTimer = null;
        this.bound = false;
        this.loading = false;
        this.loaded = false;
    }

    el(id) {
        return document.getElementById(id);
    }

    node(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = text;
        return node;
    }

    bind() {
        if (this.bound) return;
        this.bound = true;
        const segments = this.el('detection-segments');
        if (segments) {
            segments.addEventListener('click', (event) => {
                const button = event.target.closest('[data-detection-filter]');
                if (!button) return;
                this.filter = button.dataset.detectionFilter;
                this.selectedId = null;
                this.detail = null;
                this.load({ quiet: true });
            });
        }
        const search = this.el('detection-filter');
        if (search) {
            search.addEventListener('input', () => {
                clearTimeout(this.searchTimer);
                this.searchTimer = setTimeout(() => {
                    this.query = search.value.trim();
                    this.load({ quiet: true });
                }, DET_SEARCH_DELAY_MS);
            });
        }
        const refresh = this.el('detection-refresh');
        if (refresh) refresh.addEventListener('click', () => this.load());
    }

    /* Called when the page is opened. Keeps refreshing while it is visible. */
    async load({ quiet = false } = {}) {
        this.bind();
        this.start();
        if (this.loading) return;
        this.loading = true;
        const body = this.el('detection-body');
        if (body) body.setAttribute('aria-busy', 'true');
        if (!quiet && !this.loaded) this.setStatus('Loading detections…');
        try {
            const api = this.controller.api;
            // A refresh re-reads as many rows as are on screen, so "Show more" is not undone by it.
            const limit = Math.max(DET_PAGE_SIZE, this.rows.length);
            const [list, detail] = await Promise.all([
                api.getDetections({ filter: this.filter, q: this.query, limit, offset: 0 }),
                this.selectedId ? api.getDetection(this.selectedId) : Promise.resolve(null),
            ]);
            if (!list || list.success === false) {
                this.fail((list && (list.error || list.detail)) || 'Could not load detections.');
                return;
            }
            this.rows = list.detections || [];
            this.total = list.total || 0;
            this.counts = list.counts || null;
            this.agreement = list.agreement || null;
            if (detail) this.applyDetail(this.selectedId, detail);
            this.loaded = true;
            this.clearStatus();
            this.render();
            const stamp = this.el('detection-updated');
            if (stamp) stamp.textContent = `Updated ${new Date().toLocaleTimeString()}`;
        } finally {
            this.loading = false;
            if (body) body.setAttribute('aria-busy', 'false');
        }
    }

    async showMore() {
        const result = await this.controller.api.getDetections({
            filter: this.filter, q: this.query, limit: DET_PAGE_SIZE, offset: this.rows.length,
        });
        if (!result || result.success === false) {
            this.fail((result && (result.error || result.detail)) || 'Could not load more detections.');
            return;
        }
        this.rows = this.rows.concat(result.detections || []);
        this.total = result.total || this.total;
        this.renderList();
    }

    start() {
        if (this.timer) return;
        this.timer = setInterval(() => {
            if (document.hidden) return;
            this.load({ quiet: true });
        }, DET_REFRESH_MS);
    }

    stop() {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
    }

    // -- rendering ---------------------------------------------------------
    render() {
        this.renderAgreement();
        this.renderBar();
        this.renderSegments();
        this.renderList();
        this.renderDetail();
    }

    /* Only blind findings count: a model that saw the analyst's decision proves nothing by repeating it. */
    renderAgreement() {
        const line = this.el('detection-agreement');
        if (!line) return;
        const agreement = this.agreement || { compared: 0, agree: 0, not_compared: 0 };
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

    renderBar() {
        const host = this.el('detection-bar');
        if (!host) return;
        const counts = this.counts || {};
        const total = DET_VERDICTS.reduce((sum, [id]) => sum + (counts[id] || 0), 0);
        host.replaceChildren();
        host.hidden = !total;
        if (!total) return;
        DET_VERDICTS.forEach(([id, label]) => {
            const count = counts[id] || 0;
            if (!count) return;
            const part = this.node('span', `det-bar-part verdict-${id}`);
            part.style.flexGrow = String(count);
            part.title = `${label}: ${count}`;
            host.append(part);
        });
    }

    renderSegments() {
        const bar = this.el('detection-segments');
        if (!bar) return;
        const counts = this.counts || {};
        const segments = [['all', 'All']]
            .concat(DET_VERDICTS)
            .concat([['untriaged', 'Not triaged']]);
        bar.replaceChildren();
        segments.forEach(([id, label]) => {
            const button = this.node('button', id === this.filter ? 'btn btn-primary btn-sm' : 'btn btn-secondary btn-sm');
            if (DET_VERDICT_LABEL[id]) button.append(this.node('span', `det-dot verdict-${id}`));
            button.append(document.createTextNode(`${label} ${counts[id] || 0}`));
            button.type = 'button';
            button.dataset.detectionFilter = id;
            button.setAttribute('aria-pressed', id === this.filter ? 'true' : 'false');
            bar.append(button);
        });
    }

    renderList() {
        const host = this.el('detection-table');
        if (!host) return;
        host.replaceChildren();
        if (!this.rows.length) {
            host.append(this.filter === 'all' && !this.query ? this.emptyState() : this.node('p', 'page-note', 'Nothing matches this filter.'));
            return;
        }
        const wrap = this.node('div', 'page-table-wrap');
        const table = this.node('table', 'page-table det-table');
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        ['Time', 'Severity', 'Detection', 'Host', 'Falcon', 'Agent'].forEach((label) => {
            const cell = this.node('th', null, label);
            cell.scope = 'col';
            headRow.append(cell);
        });
        head.append(headRow);
        const body = document.createElement('tbody');
        this.rows.forEach((item) => body.append(this.row(item)));
        table.append(head, body);
        wrap.append(table);
        host.append(wrap);
        if (this.rows.length < this.total) {
            const more = this.node('button', 'btn btn-secondary btn-sm det-more', `Show more (${this.rows.length} of ${this.total})`);
            more.type = 'button';
            more.addEventListener('click', () => this.showMore());
            host.append(more);
        }
    }

    emptyState() {
        const box = this.node('div', 'det-empty');
        box.append(this.node('strong', null, 'No detections stored yet'));
        box.append(this.node('p', 'page-note', 'Start the poller on the Triage page. It pulls open endpoint alerts from Falcon and they appear here.'));
        return box;
    }

    verdictBadge(verdict) {
        return this.node('span', `det-badge verdict-${verdict}`, DET_VERDICT_LABEL[verdict] || verdict);
    }

    severityBadge(severity) {
        const text = severity || '—';
        return this.node('span', `det-sev sev-${String(text).toLowerCase()}`, text);
    }

    row(item) {
        const line = document.createElement('tr');
        line.className = 'page-row-link' + (item.id === this.selectedId ? ' is-selected' : '');
        line.tabIndex = 0;
        line.setAttribute('role', 'link');
        line.setAttribute('aria-label', `Open detection ${item.description || item.id}`);
        const open = () => this.select(item.id);
        line.addEventListener('click', open);
        line.addEventListener('keydown', (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                open();
            }
        });
        const when = this.node('td', 'num');
        const time = this.node('time', 'page-time', detWhen(item.created_at));
        time.dateTime = item.created_at || '';
        when.append(time);
        const severity = this.node('td');
        severity.append(this.severityBadge(item.severity));
        const what = this.node('td', 'page-wrap');
        const title = this.node('span', 'det-what', item.description || item.id);
        if (item.duplicate_count > 0) title.append(this.node('span', 'det-repeat', `×${item.duplicate_count + 1}`));
        what.append(title);
        const host = this.node('td', 'det-mono', item.hostname || item.endpoint_id || '—');
        // What the analyst did in Falcon (new, in_progress, reopened, closed), as of the last poll.
        const falcon = item.falcon || {};
        const falconText = falcon.status ? detWords(falcon.status) + (falcon.resolution ? ` (${detWords(falcon.resolution)})` : '') : '—';
        const falconCell = this.node('td', null, falconText);
        line.append(when, severity, what, host, falconCell, this.agentCell(item));
        return line;
    }

    agentCell(item) {
        const cell = this.node('td');
        const finding = item.finding;
        if (!finding) {
            const waiting = item.state === 'queued' || item.state === 'failed';
            cell.append(this.node('span', waiting ? `det-flag${item.state === 'failed' ? '' : ' is-ok'}` : 'det-conf', waiting ? item.state : 'Not triaged'));
            return cell;
        }
        const confidence = finding.percent != null ? `${finding.percent}%` : finding.confidence;
        cell.append(this.verdictBadge(finding.verdict), this.node('span', 'det-conf', confidence));
        if (finding.agreement === 'differs') cell.append(this.node('span', 'det-flag', 'differs from analyst'));
        if (finding.agreement === 'agree') cell.append(this.node('span', 'det-flag is-ok', 'agrees with analyst'));
        return cell;
    }

    // -- detail ------------------------------------------------------------
    applyDetail(id, data) {
        if (this.selectedId !== id) return;
        if (data && data.success !== false && data.detection) this.detail = data.detection;
        else this.detail = { error: (data && (data.error || data.detail)) || 'Could not load this detection.' };
    }

    async select(id) {
        this.selectedId = id;
        this.detail = null;
        this.renderList();
        this.renderDetail();
        const data = await this.controller.api.getDetection(id);
        this.applyDetail(id, data);
        if (this.selectedId === id) this.renderDetail();
    }

    closeDetail() {
        this.selectedId = null;
        this.detail = null;
        this.renderList();
        this.renderDetail();
    }

    renderDetail() {
        const host = this.el('detection-detail');
        if (!host) return;
        host.replaceChildren();
        host.classList.toggle('has-selection', Boolean(this.selectedId));
        if (!this.selectedId) return;
        const detail = this.detail;
        if (!detail) {
            host.append(this.node('p', 'page-note', 'Loading…'));
            return;
        }
        if (detail.error) {
            host.append(this.node('p', 'page-status is-error', detail.error));
            return;
        }
        const payload = detail.payload || {};
        const head = this.node('div', 'det-detail-head');
        const badges = this.node('div', 'det-detail-badges');
        badges.append(this.severityBadge(detail.severity));
        if (detail.finding) badges.append(this.verdictBadge(detail.finding.verdict), this.node('span', 'det-conf', detConfidence(detail.finding)));
        head.append(badges);
        head.append(this.node('h3', null, detail.description || detail.id));
        head.append(this.node('p', 'page-caption', `Host ${payload.hostname || detail.endpoint_id || '—'} · ${detWhen(detail.created_at)}`));
        const close = this.node('button', 'btn btn-secondary btn-sm det-close', 'Close');
        close.type = 'button';
        close.addEventListener('click', () => this.closeDetail());
        head.append(close);
        host.append(head);

        if (detail.duplicate_of) {
            host.append(this.node('p', 'det-note', `This alert repeats ${detail.duplicate_of}. It is never triaged on its own.`));
        }

        host.append(this.section('Status', this.statuses(detail)));
        host.append(this.section('Alert', this.facts(detail, payload)));

        const finding = detail.finding;
        if (!finding) {
            host.append(this.node('p', 'page-note', 'The agent has not triaged this alert yet.'));
            // A run that used up its attempts is not retried on its own.
            if ((detail.triage || {}).state === 'failed') host.append(this.triageAgainButton(detail, 'Retry triage'));
        } else {
            if (finding.checks_total) this.renderAssessment(host, detail, finding);
            else this.renderPlainFinding(host, detail, finding);
            this.renderRun(host, finding);
        }

        const history = detail.history || [];
        if (history.length) {
            const list = this.node('ul', 'det-history');
            history.forEach((old) => {
                list.append(this.node('li', null, `${DET_VERDICT_LABEL[old.verdict] || old.verdict}, ${detConfidence(old)} · ${detWhen(old.created_at)}`));
            });
            host.append(this.section('Earlier findings', list));
        }

        const id = this.node('p', 'page-note det-id');
        id.append(document.createTextNode('Falcon composite ID '), this.node('code', null, detail.id));
        host.append(id);
    }

    /* A finding with checks: verdict note, assessment, each check with its quote, then advice. */
    renderAssessment(host, detail, finding) {
        if (finding.verdict_note) host.append(this.node('p', 'det-warning', finding.verdict_note));
        host.append(this.node('p', 'det-note', DET_PERCENT_HELP));
        host.append(this.triageAgainButton(detail));
        host.append(this.section('Ringkasan', this.node('p', 'det-text', finding.summary)));

        const assessment = finding.assessment || {};
        const grid = this.node('dl', 'det-facts');
        const add = (label, value) => {
            grid.append(this.node('dt', null, label));
            grid.append(this.node('dd', null, value || '—'));
        };
        add('Apa yang terjadi', assessment.what_happened);
        add('Izin', assessment.authorization);
        add('Dampak', assessment.impact);
        add('Belum diketahui', (assessment.unknowns || []).join('; '));
        host.append(this.section('Assessment', grid));

        const checks = this.node('ul', 'det-checks');
        (finding.checks || []).forEach((check) => {
            const [symbol, label] = DET_CHECK_STATE[check.status] || DET_CHECK_STATE.unknown;
            const item = this.node('li', `det-check is-${check.status}`);
            const head = this.node('div', 'det-check-head');
            head.append(this.node('span', 'det-check-mark', symbol), this.node('strong', null, check.id));
            if (check.mandatory) head.append(this.node('span', 'det-check-must', 'wajib'));
            head.append(this.node('span', 'det-check-state', label));
            item.append(head, this.node('p', 'det-check-question', check.question));
            if (check.answer) item.append(this.node('p', 'det-text', check.answer));
            if (check.quote) item.append(this.node('code', 'det-quote', check.quote));
            checks.append(item);
        });
        host.append(this.section('Cek', checks));
        this.renderIntel(host, finding);

        const extra = this.node('ul', 'det-checks');
        (finding.extra_findings || []).forEach((found) => {
            const item = this.node('li', `det-check is-${found.verified ? 'counted' : 'unverified'}`);
            item.append(this.node('p', 'det-text', found.finding));
            if (found.quote) item.append(this.node('code', 'det-quote', found.quote));
            if (!found.verified) item.append(this.node('span', 'det-check-state', 'kutipan tidak ditemukan'));
            extra.append(item);
        });
        if ((finding.extra_findings || []).length) host.append(this.section('Temuan lain', extra));

        host.append(this.recommendations('Rekomendasi', finding, DET_REC_LABEL_ID,
            'Belum ada rekomendasi.', 'Saran untuk analis. Agent hanya bisa membaca, tidak ada yang dijalankan otomatis.'));
        if (finding.skill) host.append(this.node('p', 'page-note det-run', `Skill: ${finding.skill} (${finding.skill_hash || '—'})`));
        host.append(this.privacyChips(finding));
    }

    /* What the intel sources said about the file hashes, as the model was shown it. Text only. */
    renderIntel(host, finding) {
        const items = finding.intel;
        if (!Array.isArray(items) || !items.length) return;
        const list = this.node('ul', 'det-checks');
        items.forEach((item) => {
            const row = this.node('li', 'det-check');
            if (item.error) {
                row.append(this.node('p', 'det-text', 'Intel tidak tersedia'));
                list.append(row);
                return;
            }
            const head = this.node('div', 'det-check-head');
            head.append(this.node('strong', null, item.role || 'hash'), this.node('code', 'det-quote', `${String(item.sha256 || '').slice(0, 12)}…`));
            row.append(head);
            (item.results || []).forEach((result) => {
                row.append(this.node('p', 'det-text', `${result.source}: ${result.status}, ${result.summary}`));
            });
            list.append(row);
        });
        host.append(this.section('Intel hash', list));
    }

    /* A finding made before there were checks. */
    renderPlainFinding(host, detail, finding) {
        host.append(this.privacyChips(finding));
        host.append(this.triageAgainButton(detail));
        host.append(this.section('Summary', this.node('p', 'det-text', finding.summary)));

        const evidence = this.node('ul', 'det-list');
        (finding.evidence || []).forEach((item) => evidence.append(this.node('li', null, item)));
        host.append(this.section('Evidence', (finding.evidence || []).length ? evidence : this.node('p', 'page-note', 'None given.')));

        host.append(this.recommendations('Recommended next steps', finding, DET_REC_LABEL,
            'No recommendations.', 'Advice for an analyst. The agent is read-only and nothing here runs automatically.'));
    }

    recommendations(title, finding, labels, empty, footnote) {
        const recs = this.node('div', 'det-recs');
        (finding.recommendations || []).forEach((rec) => {
            const row = this.node('div', 'det-rec');
            row.append(this.node('span', `det-kind kind-${rec.kind}`, labels[rec.kind] || rec.kind));
            row.append(this.node('span', 'det-text', rec.detail));
            recs.append(row);
        });
        const block = this.section(title, (finding.recommendations || []).length ? recs : this.node('p', 'page-note', empty));
        block.append(this.node('p', 'page-note det-footnote', footnote));
        return block;
    }

    /* What the agent called, which model answered, and its full answer. */
    renderRun(host, finding) {
        const calls = this.node('ol', 'det-list det-calls');
        (finding.tool_trace || []).forEach((call) => {
            const item = this.node('li');
            item.append(this.node('code', null, call.name || 'tool'));
            if (call.arguments) item.append(this.node('span', 'det-args', ` ${call.arguments}`));
            calls.append(item);
        });
        host.append(this.section('What the agent looked at', (finding.tool_trace || []).length ? calls : this.node('p', 'page-note', 'No tool calls recorded.')));

        const usage = finding.usage || {};
        const tokens = usage.total_tokens != null ? `${usage.total_tokens} tokens` : null;
        const run = [finding.model, finding.provider && `via ${finding.provider}`, finding.duration_seconds != null && `${finding.duration_seconds}s`, tokens].filter(Boolean).join(' · ');
        host.append(this.node('p', 'page-note det-run', run || 'No run details.'));

        const answer = document.createElement('details');
        answer.className = 'det-answer';
        answer.append(this.node('summary', null, "The model's full answer"));
        answer.append(this.node('pre', null, finding.answer || ''));
        host.append(answer);
    }

    /* Three separate lines, because they can disagree: Falcon says false positive while the agent says suspicious. */
    statuses(detail) {
        const list = this.node('ul', 'det-statuses');
        const line = (name, text, note, bad) => {
            const item = this.node('li');
            item.append(this.node('span', 'det-status-name', name));
            item.append(this.node('span', bad ? 'is-bad' : null, text));
            if (note) item.append(this.node('span', 'det-status-note', note));
            list.append(item);
        };
        const falcon = detail.falcon || {};
        const seen = falcon.last_seen_at ? `as of the last poll, ${detWhen(falcon.last_seen_at)}` : '';
        line('Falcon:', falcon.status ? detWords(falcon.status) + (falcon.resolution ? ` (${detWords(falcon.resolution)})` : '') : 'no status stored', seen);

        const triage = detail.triage || {};
        const job = triage.job;
        const attempts = job ? `attempt ${job.attempts} of ${job.max_attempts}` : triage.attempts ? `${triage.attempts} attempt(s)` : '';
        const failed = triage.state === 'failed';
        line('Triage:', detWords(triage.state || 'new'), [attempts, triage.last_error].filter(Boolean).join(' · '), failed);

        const finding = detail.finding;
        const repeats = detail.repeats && detail.repeats.count ? `repeated ${detail.repeats.count} more time(s)` : '';
        line('Agent:', finding ? `${DET_VERDICT_LABEL[finding.verdict] || finding.verdict}, ${detConfidence(finding)}` : 'not triaged yet', repeats);
        return list;
    }

    facts(detail, payload) {
        const process = payload.process || {};
        const grid = this.node('dl', 'det-facts');
        const add = (label, value, mono) => {
            grid.append(this.node('dt', null, label));
            grid.append(this.node('dd', mono ? 'det-mono' : null, value || '—'));
        };
        add('Severity', detail.severity);
        add('Host', payload.hostname || detail.endpoint_id);
        // The device ID (aid) is what an analyst searches the host's events with in Falcon.
        add('Device ID (aid)', detail.endpoint_id, true);
        add('User', process.user);
        add('Process', process.name);
        add('Command line', process.command_line, true);
        add('File hash', detail.file_hash, true);
        add('First seen', detWhen(detail.first_seen_at));
        return grid;
    }

    /* What was done to the data the model saw, and whether it tried anything it should not. */
    privacyChips(finding) {
        const chips = this.node('div', 'det-chips');
        const report = finding.redaction || {};
        if (finding.blind) {
            chips.append(this.node('span', 'det-chip is-good', 'Blind: the model could not see the analyst\'s decision'));
        } else {
            chips.append(this.node('span', 'det-chip is-warn', 'Not blind: the model could see the analyst\'s decision'));
        }
        const masked = report.emails_masked || 0;
        // Zero masked is not the same as masking being off: say so when it was off, because real addresses were sent.
        if (report.masking === false) chips.append(this.node('span', 'det-chip is-warn', 'E-mail masking was off: addresses were sent as they are'));
        if (masked) chips.append(this.node('span', 'det-chip', `${masked} e-mail address${masked === 1 ? '' : 'es'} masked`));
        (report.blocked_tools || []).forEach((name) => {
            chips.append(this.node('span', 'det-chip is-bad', `Tried a tool it may not use: ${name}`));
        });
        return chips;
    }

    triageAgainButton(detail, label = 'Triage again') {
        const button = this.node('button', 'btn btn-secondary btn-sm det-again', label);
        button.type = 'button';
        button.addEventListener('click', async () => {
            const question = detail.finding
                ? 'Triage this alert again? It is one more AI run and uses tokens. The new finding is added next to this one.'
                : 'Retry this alert? It goes back to the queue and is one more AI run, which uses tokens.';
            if (!window.confirm(question)) return;
            button.disabled = true;
            const result = await this.controller.api.retriageDetection(detail.id);
            button.disabled = false;
            if (!result || result.success === false) {
                this.fail((result && (result.error || result.detail)) || 'Could not queue the alert again.');
                return;
            }
            this.clearStatus();
            if (window.toast) window.toast.success('Queued. It is triaged once the worker is running.', { key: 'detection-again' });
            this.load({ quiet: true });
        });
        return button;
    }

    section(title, content) {
        const block = this.node('section', 'det-section');
        block.append(this.node('h4', null, title), content);
        return block;
    }

    // -- status ------------------------------------------------------------
    setStatus(text) {
        const status = this.el('detection-status');
        if (!status) return;
        status.hidden = false;
        status.classList.remove('is-error');
        status.textContent = text;
    }

    clearStatus() {
        const status = this.el('detection-status');
        if (!status) return;
        status.textContent = '';
        status.hidden = true;
        status.classList.remove('is-error');
    }

    fail(message) {
        const status = this.el('detection-status');
        if (!status) return;
        status.hidden = false;
        status.classList.add('is-error');
        status.textContent = message;
    }
}
