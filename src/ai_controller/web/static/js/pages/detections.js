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
const DET_PERCENT_HELP = 'Persentase menghitung cek yang kutipan buktinya ditemukan di data. Itu bukan jaminan verdictnya benar.';
const DET_PAGE_SIZE = 50;
const DET_REFRESH_MS = 8000;
const DET_SEARCH_DELAY_MS = 300;
const DET_VIEW_STORAGE_KEY = 'samigpt.detection.view';
const DET_SVG_NS = 'http://www.w3.org/2000/svg';

function detSvg(viewBox, paths, className) {
    const svg = document.createElementNS(DET_SVG_NS, 'svg');
    svg.setAttribute('viewBox', viewBox);
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    if (className) svg.setAttribute('class', className);
    paths.forEach((d) => {
        const path = document.createElementNS(DET_SVG_NS, 'path');
        path.setAttribute('d', d);
        svg.append(path);
    });
    return svg;
}

function detSeverityIcon(level) {
    if (level === 'critical') {
        return detSvg('0 0 24 24', [
            'M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86L7.86 2Z',
            'M12 8v4',
            'M12 16h.01',
        ], 'det-flame-svg');
    }
    if (level === 'high' || level === 'medium') {
        return detSvg('0 0 24 24', [
            'M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z',
            'M12 9v4',
            'M12 17h.01',
        ], 'det-flame-svg');
    }
    return detSvg('0 0 24 24', [
        'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z',
        'M12 16v-4',
        'M12 8h.01',
    ], 'det-flame-svg');
}

function detShortId(id) {
    const text = String(id || '');
    if (text.length <= 18) return text;
    return `${text.slice(0, 8)}…${text.slice(-6)}`;
}

/* Short local time without the zone name, so cards stay scannable. */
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

function detLoadViewMode() {
    try {
        const saved = localStorage.getItem(DET_VIEW_STORAGE_KEY);
        if (saved === 'list' || saved === 'split') return saved;
    } catch (_) {}
    return 'list';
}

class DetectionsManager {
    constructor(controller) {
        this.controller = controller;
        this.filter = 'all'; // all | untriaged | a verdict
        this.severity = ''; // '' | high_plus | critical | high | medium | low | informational
        this.falconStatus = ''; // '' | open | closed
        this.query = '';
        this.viewMode = detLoadViewMode(); // list (IRIS expandable cards) | split
        this.rows = [];
        this.total = 0;
        this.counts = null;
        this.agreement = null;
        this.selectedId = null;
        this.focusedId = null;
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
        const switcher = this.el('detection-view-switcher');
        if (switcher) {
            switcher.addEventListener('click', (event) => {
                const button = event.target.closest('[data-det-view]');
                if (!button) return;
                this.setViewMode(button.dataset.detView);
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
            search.addEventListener('keydown', (event) => {
                if (event.key === 'Escape') {
                    search.blur();
                }
            });
        }
        const severitySelect = this.el('detection-severity');
        if (severitySelect) {
            severitySelect.addEventListener('change', () => {
                this.severity = severitySelect.value || '';
                this.selectedId = null;
                this.focusedId = null;
                this.detail = null;
                this.load({ quiet: true });
            });
        }
        const openOnly = this.el('detection-open-only');
        if (openOnly) {
            openOnly.addEventListener('click', () => {
                this.falconStatus = this.falconStatus === 'open' ? '' : 'open';
                this.selectedId = null;
                this.focusedId = null;
                this.detail = null;
                this.syncFilterControls();
                this.load({ quiet: true });
            });
        }
        const refresh = this.el('detection-refresh');
        if (refresh) refresh.addEventListener('click', () => this.load());
        if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
            document.addEventListener('keydown', (event) => this.handleKeydown(event));
        }
        this.syncViewControls();
        this.syncFilterControls();
    }

    syncFilterControls() {
        const severitySelect = this.el('detection-severity');
        if (severitySelect) severitySelect.value = this.severity || '';
        const openOnly = this.el('detection-open-only');
        if (openOnly) {
            const on = this.falconStatus === 'open';
            openOnly.className = `btn btn-sm det-open-toggle ${on ? 'btn-primary' : 'btn-secondary'}`;
            openOnly.setAttribute('aria-pressed', on ? 'true' : 'false');
        }
    }

    openWithFilter({ filter = 'all', severity = '', falconStatus = '' } = {}) {
        this.filter = filter || 'all';
        this.severity = severity || '';
        this.falconStatus = falconStatus || '';
        this.selectedId = null;
        this.focusedId = null;
        this.detail = null;
        this.syncFilterControls();
    }

    handleKeydown(event) {
        if (!this.controller || this.controller.activeSection !== 'detection') return;
        if (event.ctrlKey || event.metaKey || event.altKey) return;
        const modal = document.getElementById('quick-jump-modal');
        if (modal && modal.style.display === 'flex') return;
        const target = event.target;
        const inField = target && (
            target.tagName === 'INPUT'
            || target.tagName === 'TEXTAREA'
            || target.tagName === 'SELECT'
            || target.isContentEditable
        );
        if (inField) return;

        if (event.key === '/') {
            const search = this.el('detection-filter');
            if (search) {
                event.preventDefault();
                search.focus();
                search.select();
            }
            return;
        }
        if (event.key === 'Escape') {
            if (this.selectedId) {
                event.preventDefault();
                this.closeDetail();
            } else if (this.focusedId) {
                event.preventDefault();
                this.focusedId = null;
                this.renderList();
            }
            return;
        }
        if (!this.rows.length) return;

        if (event.key === 'ArrowDown' || event.key === 'j') {
            event.preventDefault();
            this.moveFocus(1);
            return;
        }
        if (event.key === 'ArrowUp' || event.key === 'k') {
            event.preventDefault();
            this.moveFocus(-1);
            return;
        }
        if (event.key === 'Enter' && this.focusedId) {
            const active = document.activeElement;
            if (active && active.closest && active.closest('button, a')) return;
            event.preventDefault();
            if (this.viewMode === 'list' && this.selectedId === this.focusedId) {
                this.closeDetail();
            } else {
                this.select(this.focusedId);
            }
        }
    }

    moveFocus(delta) {
        const currentId = this.focusedId || this.selectedId;
        const idx = currentId ? this.rows.findIndex((row) => row.id === currentId) : -1;
        const nextIdx = idx === -1
            ? (delta > 0 ? 0 : this.rows.length - 1)
            : Math.max(0, Math.min(this.rows.length - 1, idx + delta));
        const next = this.rows[nextIdx];
        if (!next) return;
        this.focusedId = next.id;
        if (this.viewMode === 'split' || this.selectedId) {
            this.select(next.id);
        } else {
            this.renderList();
        }
        const table = this.el('detection-table');
        if (!table) return;
        const card = Array.from(table.querySelectorAll('.det-card')).find((el) => el.dataset.detRowId === next.id);
        if (card && typeof card.scrollIntoView === 'function') {
            card.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        }
    }

    setViewMode(mode) {
        if (mode !== 'list' && mode !== 'split') return;
        if (this.viewMode === mode) return;
        this.viewMode = mode;
        try {
            localStorage.setItem(DET_VIEW_STORAGE_KEY, mode);
        } catch (_) {}
        this.syncViewControls();
        this.renderList();
        this.renderDetail();
    }

    syncViewControls() {
        const layout = this.el('detection-layout');
        if (layout) {
            layout.classList.toggle('is-list-mode', this.viewMode === 'list');
            layout.classList.toggle('is-split-mode', this.viewMode === 'split');
        }
        const switcher = this.el('detection-view-switcher');
        if (!switcher) return;
        switcher.querySelectorAll('[data-det-view]').forEach((button) => {
            const active = button.dataset.detView === this.viewMode;
            button.classList.toggle('is-active', active);
            button.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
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
                api.getDetections({
                    filter: this.filter,
                    q: this.query,
                    severity: this.severity,
                    falconStatus: this.falconStatus,
                    limit,
                    offset: 0,
                }),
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
            filter: this.filter,
            q: this.query,
            severity: this.severity,
            falconStatus: this.falconStatus,
            limit: DET_PAGE_SIZE,
            offset: this.rows.length,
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
        const scroller = this.el('detection-content');
        const savedScroll = scroller ? scroller.scrollTop : 0;
        this.syncViewControls();
        this.syncFilterControls();
        this.renderAgreement();
        this.renderBar();
        this.renderSegments();
        this.renderList();
        this.renderDetail();
        if (scroller && savedScroll) scroller.scrollTop = savedScroll;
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
            const unfiltered = this.filter === 'all' && !this.query && !this.severity && !this.falconStatus;
            host.append(unfiltered ? this.emptyState() : this.node('p', 'page-note', 'Nothing matches this filter.'));
            return;
        }
        if (this.viewMode === 'list') {
            host.append(this.columnHeader());
        }
        const list = this.node('div', `det-card-list${this.viewMode === 'split' ? ' is-compact' : ''}`);
        this.rows.forEach((item) => list.append(this.row(item)));
        host.append(list);
        if (this.rows.length < this.total) {
            const more = this.node('button', 'btn btn-secondary btn-sm det-more', `Show more (${this.rows.length} of ${this.total})`);
            more.type = 'button';
            more.addEventListener('click', () => this.showMore());
            host.append(more);
        }
    }

    columnHeader() {
        const head = this.node('div', 'det-list-cols');
        head.setAttribute('aria-hidden', 'true');
        head.append(
            this.node('div', null, 'Alert'),
            this.node('div', 'det-col-sev', 'Severity'),
            this.node('div', 'det-col-agent', 'Agent verdict'),
            this.node('div', 'det-col-sync', 'Analyst'),
            this.node('div', 'det-col-action'),
        );
        return head;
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
        const level = String(text).toLowerCase();
        const badge = this.node('span', `det-sev sev-${level}`);
        badge.append(this.node('span', 'det-sev-dot'), document.createTextNode(text));
        return badge;
    }

    statusBubble(item) {
        const finding = item.finding;
        let cls = 'det-card-subbadge';
        let symbol = '–';
        let tip = 'Not triaged yet';
        if (finding) {
            cls += ` verdict-${finding.verdict}`;
            if (finding.verdict === 'true_positive') symbol = '!';
            else if (finding.verdict === 'suspicious') symbol = '?';
            else if (finding.verdict === 'benign' || finding.verdict === 'false_positive') symbol = '✓';
            else symbol = '•';
            tip = `Agent: ${DET_VERDICT_LABEL[finding.verdict] || finding.verdict}`;
        } else if (item.state === 'queued') {
            cls += ' is-queued';
            symbol = '…';
            tip = 'Queued for AI triage';
        } else if (item.state === 'failed') {
            cls += ' is-failed';
            symbol = '×';
            tip = 'Triage failed';
        } else {
            cls += ' is-untriaged';
        }
        const badge = this.node('span', cls, symbol);
        badge.title = tip;
        badge.setAttribute('aria-hidden', 'true');
        return badge;
    }

    syncCell(item) {
        const wrap = this.node('div', 'det-col-sync');
        const finding = item.finding;
        if (finding && finding.agreement === 'differs') {
            const flag = this.node('span', 'det-flag', 'Differs');
            flag.title = 'Agent verdict differs from analyst';
            wrap.append(flag);
        } else if (finding && finding.agreement === 'agree') {
            const flag = this.node('span', 'det-flag is-ok', 'Agrees');
            flag.title = 'Agent verdict agrees with analyst';
            wrap.append(flag);
        } else {
            wrap.append(this.node('span', 'det-sync-none', '—'));
        }
        return wrap;
    }

    row(item) {
        const level = String(item.severity || 'none').toLowerCase();
        const isSelected = item.id === this.selectedId;
        const isFocused = item.id === this.focusedId && !isSelected;
        const isInlineExpanded = this.viewMode === 'list' && isSelected;
        const falcon = item.falcon || {};
        const isClosed = String(falcon.status || '').toLowerCase() === 'closed';

        const card = this.node(
            'article',
            `det-row det-card row-${level}${isSelected ? ' is-selected' : ''}${isFocused ? ' is-focused' : ''}${isInlineExpanded ? ' is-expanded' : ''}${isClosed && !isSelected ? ' is-spent' : ''}`,
        );
        card.dataset.detRowId = item.id;

        const head = this.node('div', 'det-card-head');
        const toggle = () => {
            if (this.viewMode === 'list' && this.selectedId === item.id) {
                this.closeDetail();
                return;
            }
            this.select(item.id);
        };
        head.addEventListener('click', toggle);

        // Col 1: IRIS circular flame + mini agent sub-badge + title & quiet metadata
        const mainTrigger = this.node('div', 'det-card-trigger');
        mainTrigger.tabIndex = 0;
        mainTrigger.setAttribute('role', 'button');
        mainTrigger.setAttribute('aria-expanded', isInlineExpanded ? 'true' : 'false');
        mainTrigger.setAttribute('aria-label', `Open detection ${item.description || item.id}`);
        mainTrigger.addEventListener('keydown', (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                toggle();
            }
        });

        const iconStack = this.node('div', 'det-card-icon-stack');
        const flame = this.node('span', `det-card-flame sev-${level}`);
        flame.title = `Severity: ${item.severity || 'Unspecified'}`;
        flame.append(detSeverityIcon(level));
        iconStack.append(flame, this.statusBubble(item));

        const copy = this.node('div', 'det-card-copy');
        const titleRow = this.node('div', 'det-card-title-row');
        const title = this.node('span', 'det-what', item.description || item.id);
        title.title = item.description || item.id;
        titleRow.append(title);
        if (item.duplicate_count > 0) {
            titleRow.append(this.node('span', 'det-repeat', `×${item.duplicate_count + 1}`));
        }

        const meta = this.node('div', 'det-card-meta');
        const hostChip = this.node('span', 'det-mono det-meta-host', item.hostname || item.endpoint_id || '—');
        const idChip = this.node('span', 'det-mono det-meta-id', `#${detShortId(item.id)}`);
        idChip.title = item.id;
        const time = this.node('time', 'page-time', detWhen(item.created_at));
        time.dateTime = item.created_at || '';

        const falconText = falcon.status
            ? detWords(falcon.status) + (falcon.resolution ? ` (${detWords(falcon.resolution)})` : '')
            : null;
        meta.append(hostChip);
        if (falconText) {
            meta.append(this.node('span', 'det-meta-sep', '·'), this.node('span', 'det-meta-falcon', `Falcon: ${falconText}`));
        }
        meta.append(this.node('span', 'det-meta-sep', '·'), idChip, this.node('span', 'det-meta-sep', '·'), time);
        copy.append(titleRow, meta);

        mainTrigger.append(iconStack, copy);

        // Col 2: Fixed-width Severity track
        const sevCol = this.node('div', 'det-col-sev');
        sevCol.append(this.severityBadge(item.severity));

        // Col 3: Fixed-width Agent verdict + normalized segmented progress bar
        const agentCol = this.agentCell(item);

        // Col 4: Dedicated Analyst sync track
        const syncCol = this.syncCell(item);

        // Col 5: Sleek icon-only expand chevron
        const actionCol = this.node('div', 'det-col-action');
        if (this.viewMode === 'list') {
            const chevronBtn = this.node('button', 'det-card-expand');
            chevronBtn.type = 'button';
            chevronBtn.setAttribute('aria-expanded', isInlineExpanded ? 'true' : 'false');
            chevronBtn.setAttribute('aria-label', isInlineExpanded ? 'Collapse detection details' : 'Expand detection details');
            chevronBtn.title = isInlineExpanded ? 'Collapse details' : 'Expand details';
            chevronBtn.append(detSvg('0 0 24 24', ['m6 9 6 6 6-6'], 'det-chevron-svg'));
            chevronBtn.addEventListener('click', (event) => {
                event.stopPropagation();
                toggle();
            });
            actionCol.append(chevronBtn);
        }

        head.append(mainTrigger, sevCol, agentCol, syncCol, actionCol);
        card.append(head);

        if (isInlineExpanded) {
            const inlineBody = this.node('div', 'det-card-body');
            inlineBody.dataset.detInlineId = item.id;
            card.append(inlineBody);
        }

        return card;
    }

    /* One equal-width segment per check of the skill; filled ones have their quote in the data. */
    meter(proven, total) {
        const bar = this.node('span', 'det-meter');
        bar.setAttribute('role', 'img');
        bar.setAttribute('aria-label', `${proven} of ${total} checks proven`);
        bar.title = `${proven} of ${total} checks proven`;
        for (let index = 0; index < total; index += 1) bar.append(this.node('span', index < proven ? 'is-on' : null));
        return bar;
    }

    agentCell(item) {
        const wrap = this.node('div', 'det-col-agent det-card-agent');
        const finding = item.finding;
        if (!finding) {
            const waiting = item.state === 'queued' || item.state === 'failed';
            wrap.append(this.node('span', waiting ? `det-flag${item.state === 'failed' ? '' : ' is-ok'}` : 'det-conf', waiting ? item.state : 'Not triaged'));
            return wrap;
        }
        const top = this.node('div', 'det-card-agent-top');
        const confidence = finding.percent != null ? `${finding.percent}%` : finding.confidence;
        top.append(this.verdictBadge(finding.verdict), this.node('span', 'det-conf', confidence));
        wrap.append(top);
        if (finding.checks_total) {
            const sub = this.node('div', 'det-card-agent-sub');
            const answered = finding.checks_answered || 0;
            sub.append(
                this.meter(answered, finding.checks_total),
                this.node('span', 'det-meter-ratio', `${answered}/${finding.checks_total}`),
            );
            wrap.append(sub);
        }
        return wrap;
    }

    // -- detail ------------------------------------------------------------
    applyDetail(id, data) {
        if (this.selectedId !== id) return;
        if (data && data.success !== false && data.detection) this.detail = data.detection;
        else this.detail = { error: (data && (data.error || data.detail)) || 'Could not load this detection.' };
    }

    async select(id) {
        this.selectedId = id;
        this.focusedId = id;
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
        const aside = this.el('detection-detail');
        if (this.viewMode === 'list') {
            if (aside) {
                aside.replaceChildren();
                aside.classList.remove('has-selection');
            }
            if (!this.selectedId) return;
            const table = this.el('detection-table');
            if (!table) return;
            const inlineHost = Array.from(table.querySelectorAll('.det-card-body')).find(
                (el) => el.dataset.detInlineId === this.selectedId,
            );
            if (inlineHost) this.detailView.render(inlineHost, this.detail, { inline: true });
            return;
        }
        if (aside) this.detailView.render(aside, this.detail, { inline: false });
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
