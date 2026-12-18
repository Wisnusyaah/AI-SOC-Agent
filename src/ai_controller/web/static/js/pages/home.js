/* Home page: today's triage at a glance. It only reads. Verdict names come from detections.js; every value that
 * came from an alert is put on the page with textContent. */

const HOME_REFRESH_MS = 15000;
const HOME_ASSISTANT_MS = 60000;
const HOME_LIST_LIMIT = 500; // the most the API returns at once; beyond it the page says so

/* An alert an analyst has not closed in Falcon (as of the last poll) still waits for a decision. */
function homeWaiting(rows) {
    return rows.filter((row) => (row.falcon || {}).status !== 'closed');
}

/* The API returns only the newest rows. When there are more, a count is a lower bound and "none" is not known. */
function homeCutOff(data) {
    return ((data || {}).total || 0) > ((data || {}).detections || []).length;
}

function homeCount(open, data) {
    return homeCutOff(data) ? `${open}+` : String(open);
}

function homeNothingOpen(truePositive, suspicious) {
    return homeCutOff(truePositive) || homeCutOff(suspicious)
        ? 'Nothing open among the newest alerts. There are older ones: check the Detection page.'
        : 'Nothing true positive or suspicious is still open.';
}

/* True positives first, then suspicious ones, newest first within each. */
function homeNeedsDecision(truePositive, suspicious, limit) {
    const newest = (a, b) => String(b.created_at).localeCompare(String(a.created_at));
    return [...homeWaiting(truePositive).sort(newest), ...homeWaiting(suspicious).sort(newest)].slice(0, limit);
}

/* Only blind findings are compared, so "no figure yet" is not the same as 0%. */
function homeAgreement(agreement) {
    const { agree = 0, compared = 0 } = agreement || {};
    return compared ? `${Math.round((100 * agree) / compared)}%` : '—';
}

class HomeManager {
    constructor(controller) {
        this.controller = controller;
        this.timer = null;
        this.assistantTimer = null;
        this.loading = false;
        this.bound = false;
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
        const refresh = this.el('home-refresh');
        if (refresh) refresh.addEventListener('click', () => this.load());
    }

    async load() {
        this.bind();
        this.start();
        if (this.loading) return;
        this.loading = true;
        try {
            const api = this.controller.api;
            const [summary, service, truePositive, suspicious, daily] = await Promise.all([
                api.getTriageSummary(),
                api.getTriageService(),
                api.getDetections({ filter: 'true_positive', limit: HOME_LIST_LIMIT }),
                api.getDetections({ filter: 'suspicious', limit: HOME_LIST_LIMIT }),
                api.getDetectionDaily(7),
            ]);
            const failed = [summary, truePositive, suspicious, daily].find((data) => !data || data.success === false);
            this.status(failed ? (failed.error || failed.detail || 'Could not load the overview.') : '');
            if (failed) return;
            const counts = truePositive.counts || {};
            const open = homeWaiting(truePositive.detections || []);
            const jobs = ((summary.jobs || {}).states) || {};
            this.renderStats(jobs, counts, truePositive.agreement, homeCount(open.length, truePositive));
            this.renderChart(daily.days || []);
            this.renderVerdicts(counts);
            this.renderDecide(homeNeedsDecision(truePositive.detections || [], suspicious.detections || [], 5),
                homeNothingOpen(truePositive, suspicious));
            this.renderHealth(service && service.success !== false ? service : null, jobs);
            this.renderAssistant(open.length, truePositive);
            const stamp = this.el('home-updated');
            if (stamp) stamp.textContent = `Updated ${new Date().toLocaleTimeString()}`;
        } finally {
            this.loading = false;
        }
    }

    start() {
        if (this.timer) return;
        this.timer = setInterval(() => {
            if (!document.hidden) this.load();
        }, HOME_REFRESH_MS);
    }

    stop() {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
    }

    /* The card at the foot of the sidebar is visible on every page, so it keeps itself up to date. */
    watchAssistant() {
        if (this.assistantTimer) return;
        this.assistantTimer = setInterval(async () => {
            if (document.hidden) return;
            const data = await this.controller.api.getDetections({ filter: 'true_positive', limit: HOME_LIST_LIMIT });
            if (data && data.success !== false) this.renderAssistant(homeWaiting(data.detections || []).length, data);
        }, HOME_ASSISTANT_MS);
    }

    status(message) {
        const line = this.el('home-status');
        if (!line) return;
        line.hidden = !message;
        line.textContent = message;
    }

    renderStats(jobs, counts, agreement, open) {
        const host = this.el('home-stats');
        if (!host) return;
        const total = counts.all || 0;
        const compared = (agreement || {}).compared || 0;
        const hasOpenTp = Number.parseInt(open, 10) > 0;
        const stats = [
            ['Waiting for triage', jobs.queued || 0, `${jobs.running || 0} running now`, () => this.openTriage('active')],
            ['True positive', counts.true_positive || 0, `${open} not closed in Falcon`,
                () => this.openDetections({ filter: 'true_positive', falconStatus: hasOpenTp ? 'open' : '' })],
            ['Triaged', total - (counts.untriaged || 0), `of ${total} alerts`, () => this.openDetections({ filter: 'all' })],
            ['Agreement with analyst', homeAgreement(agreement),
                compared ? `${agreement.agree} of ${compared} blind findings` : 'nothing to compare yet',
                () => this.openDetections({ filter: 'all' })],
        ];
        host.replaceChildren(...stats.map(([label, value, note, onClick]) => {
            const card = this.node('button', 'home-card home-stat is-interactive');
            card.type = 'button';
            card.append(this.node('h3', null, label), this.node('p', 'home-value', String(value)), this.node('p', 'home-note', note));
            card.addEventListener('click', onClick);
            return card;
        }));
    }

    renderChart(days) {
        const host = this.el('home-chart');
        if (!host) return;
        const most = Math.max(0, ...days.map((day) => day.count));
        if (!most) {
            host.replaceChildren(this.node('p', 'page-note', 'No alerts in the last 7 days.'));
            return;
        }
        const chart = this.node('ol', 'home-bars');
        days.forEach((day) => {
            const item = this.node('li');
            const name = new Date(`${day.date}T00:00:00Z`).toLocaleDateString(undefined, { weekday: 'short', timeZone: 'UTC' });
            const bar = this.node('span', 'home-bar');
            bar.style.height = `${Math.round((100 * day.count) / most)}%`;
            const track = this.node('span', 'home-track');
            track.append(bar);
            item.title = `${day.date}: ${day.count} alert(s)`;
            item.append(this.node('span', 'home-bar-value', String(day.count)), track, this.node('span', 'home-note', name));
            chart.append(item);
        });
        host.replaceChildren(chart);
    }

    renderVerdicts(counts) {
        const host = this.el('home-verdicts');
        if (!host) return;
        const total = DET_VERDICTS.reduce((sum, [id]) => sum + (counts[id] || 0), 0);
        if (!total) {
            host.replaceChildren(this.node('p', 'page-note', 'No findings yet.'));
            return;
        }
        const bar = this.node('div', 'det-bar');
        bar.setAttribute('aria-hidden', 'true');
        const legend = this.node('ul', 'home-legend');
        DET_VERDICTS.forEach(([id, label]) => {
            const count = counts[id] || 0;
            if (count) {
                const part = this.node('span', `det-bar-part verdict-${id}`);
                part.style.flexGrow = String(count);
                bar.append(part);
            }
            const line = this.node('li');
            line.append(this.node('span', `det-dot verdict-${id}`), this.node('span', null, label),
                this.node('strong', null, `${count} · ${Math.round((100 * count) / total)}%`));
            legend.append(line);
        });
        host.replaceChildren(bar, legend);
    }

    renderDecide(rows, nothing) {
        const host = this.el('home-decide');
        if (!host) return;
        if (!rows.length) {
            host.replaceChildren(this.node('p', 'page-note', nothing));
            return;
        }
        host.replaceChildren(...rows.map((row) => {
            const button = this.node('button', 'home-row');
            button.type = 'button';
            const words = this.node('span', 'home-row-text');
            words.append(this.node('strong', null, row.description || row.id),
                this.node('span', 'home-note', [row.hostname || row.endpoint_id, row.severity, detWhen(row.created_at)].filter(Boolean).join(' · ')));
            const verdict = (row.finding || {}).verdict;
            button.append(words, this.node('span', `det-badge verdict-${verdict}`, DET_VERDICT_LABEL[verdict] || verdict));
            button.addEventListener('click', () => this.open(row.id));
            return button;
        }));
    }

    /* Select first: the page then loads this alert, not the one that was selected before. */
    open(id) {
        this.controller.detectionsManager.select(id);
        this.controller.setActiveSection('detection');
    }

    openDetections(opts = {}) {
        if (this.controller.detectionsManager && typeof this.controller.detectionsManager.openWithFilter === 'function') {
            this.controller.detectionsManager.openWithFilter(opts);
        }
        this.controller.setActiveSection('detection');
    }

    openTriage(stateFilter = 'all') {
        if (this.controller.triageManager) {
            this.controller.triageManager.stateFilter = stateFilter;
        }
        this.controller.setActiveSection('triage');
    }

    renderHealth(service, jobs) {
        const host = this.el('home-health');
        if (!host) return;
        const part = (name) => {
            const data = (service || {})[name] || {};
            const ready = ((service || {}).ready || {})[name] || { ok: true };
            if (!service) return ['is-unknown', 'state unavailable'];
            if (data.error) return ['is-bad', data.error];
            if (data.state === 'running') return ['is-ok', 'running'];
            return ['is-off', ready.ok ? 'stopped' : ready.reason];
        };
        const lines = [
            ['Poller', ...part('poller'), 'all'],
            ['Worker', ...part('worker'), 'all'],
            ['Queue', jobs.queued ? 'is-off' : 'is-ok', `${jobs.queued || 0} waiting`, 'active'],
            ['Failed triage', jobs.failed ? 'is-bad' : 'is-ok', jobs.failed ? `${jobs.failed} ran out of attempts` : 'none', 'failed'],
        ];
        host.replaceChildren(...lines.map(([name, tone, text, filter]) => {
            const line = this.node('button', `home-health is-interactive ${tone}`);
            line.type = 'button';
            line.append(this.node('strong', null, name), this.node('span', 'home-note', text));
            line.addEventListener('click', () => this.openTriage(filter));
            return line;
        }));
    }

    renderAssistant(waiting, data) {
        const card = this.el('assistant-card');
        const text = this.el('assistant-count');
        if (!card || !text) return;
        const show = waiting > 0 || homeCutOff(data);
        card.hidden = !show;
        text.textContent = show ? `${homeCount(waiting, data)} true positive alert(s) waiting for a decision.` : '';
    }
}
