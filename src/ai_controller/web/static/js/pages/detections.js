/* Detection page: every alert Falcon reported, with what Falcon, the pipeline and the agent say about it.
 * The detail panel is drawn by detection_detail.js.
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
const DET_PERCENT_HELP = 'Cakupan bukti menghitung cek yang kutipannya ditemukan di data. Ini bukan confidence atau jaminan verdictnya benar.';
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

/* This measures verified quote coverage, not confidence that the verdict is correct. */
function detEvidenceCoverage(finding) {
    if (finding.percent != null) return `Cakupan bukti ${finding.percent}% (${finding.checks_answered} dari ${finding.checks_total} cek terverifikasi)`;
    return 'Cakupan bukti tidak tersedia';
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
        this.detailView = new DetectionDetail(this);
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
            // The analyst may pick another alert while this waits: the answer belongs to the one asked for.
            const wanted = this.selectedId;
            const [list, detail] = await Promise.all([
                api.getDetections({ filter: this.filter, q: this.query, limit, offset: 0 }),
                wanted ? api.getDetection(wanted) : Promise.resolve(null),
            ]);
            if (!list || list.success === false) {
                this.fail((list && (list.error || list.detail)) || 'Could not load detections.');
                return;
            }
            this.rows = list.detections || [];
            this.total = list.total || 0;
            this.counts = list.counts || null;
            this.agreement = list.agreement || null;
            if (detail) this.applyDetail(wanted, detail);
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
        const level = String(item.severity || 'none').toLowerCase();
        line.className = `page-row-link det-row row-${level}` + (item.id === this.selectedId ? ' is-selected' : '');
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

    /* One mark per check of the skill; the filled ones have their quote in the data. */
    meter(proven, total) {
        const bar = this.node('span', 'det-meter');
        bar.setAttribute('role', 'img');
        bar.setAttribute('aria-label', `${proven} of ${total} checks proven`);
        bar.title = `${proven} of ${total} checks proven`;
        for (let index = 0; index < total; index += 1) bar.append(this.node('span', index < proven ? 'is-on' : null));
        return bar;
    }

    agentCell(item) {
        const cell = this.node('td');
        const finding = item.finding;
        if (!finding) {
            const waiting = item.state === 'queued' || item.state === 'failed';
            cell.append(this.node('span', waiting ? `det-flag${item.state === 'failed' ? '' : ' is-ok'}` : 'det-conf', waiting ? item.state : 'Not triaged'));
            return cell;
        }
        const coverage = finding.percent != null ? `Bukti ${finding.percent}%` : 'Bukti —';
        cell.append(this.verdictBadge(finding.verdict), this.node('span', 'det-conf', coverage));
        if (finding.checks_total) cell.append(this.meter(finding.checks_answered || 0, finding.checks_total));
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
        if (host) this.detailView.render(host, this.detail);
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
