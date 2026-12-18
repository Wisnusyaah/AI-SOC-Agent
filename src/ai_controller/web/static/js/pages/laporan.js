/* The Alert Reports page: the draft reports that were made from alerts. Each opens on its own page, in a new tab, where it
 * can be corrected and printed. Every value from Falcon or the model is put on the page with textContent. */

class LaporanManager {
    /* `env` lets a test replace the confirmation dialog. */
    constructor(controller, env = {}) {
        this.controller = controller;
        this.confirm = env.confirm || ((question) => window.confirm(question));
        this.reports = [];
        this.query = '';
        this.bound = false;
    }

    el(id) {
        return document.getElementById(id);
    }

    node(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('laporan-refresh').addEventListener('click', () => this.load());
        this.el('laporan-open-detection').addEventListener('click', () => this.controller.setActiveSection('detection'));
        const search = this.el('laporan-search');
        if (search) {
            search.addEventListener('input', () => {
                this.query = String(search.value || '').trim().toLowerCase();
                this.render();
            });
        }
    }

    setStatus(text, isError = false) {
        const line = this.el('laporan-status');
        line.hidden = !text;
        line.textContent = text;
        line.className = isError ? 'page-status is-error' : 'page-status';
    }

    async load() {
        this.bind();
        this.setStatus('Loading reports…');
        const data = await this.controller.api.listSavedReports();
        if (!data || data.success === false) {
            this.setStatus((data && (data.error || data.detail)) || 'Could not load reports.', true);
            return;
        }
        this.setStatus('');
        this.reports = data.reports || [];
        this.render();
    }

    matches(report) {
        if (!this.query) return true;
        const haystack = [report.title, report.host, report.severity, report.priority, report.id]
            .filter(Boolean)
            .join(' ')
            .toLowerCase();
        return haystack.includes(this.query);
    }

    row(report) {
        const item = this.node('li', 'laporan-row');
        const main = this.node('div', 'laporan-main');
        const head = this.node('div', 'laporan-row-head');
        const severity = String(report.severity || '').toLowerCase();
        if (report.severity) {
            head.append(this.node('span', `laporan-sev is-${severity}`, report.severity));
        }
        head.append(this.node('strong', 'laporan-title', report.title));

        const meta = [report.host, report.severity, report.priority, `${report.alert_count} ${report.alert_count === 1 ? 'alert' : 'alerts'}`,
            formatPageWhen(report.created_at)].filter(Boolean).join(' · ');
        main.append(head, this.node('div', 'laporan-meta', meta));

        const open = this.node('a', 'btn btn-secondary btn-sm', 'Open');
        open.href = `/report?id=${encodeURIComponent(report.id)}`;
        open.target = '_blank';
        open.rel = 'noopener';
        const remove = this.node('button', 'btn btn-secondary btn-sm laporan-delete', 'Delete');
        remove.type = 'button';
        remove.addEventListener('click', () => this.remove(report));
        const actions = this.node('div', 'laporan-actions');
        actions.append(open, remove);

        item.append(main, actions);
        return item;
    }

    render() {
        const total = this.reports.length;
        const visible = this.reports.filter((report) => this.matches(report));
        this.el('laporan-empty').hidden = total > 0;
        const toolbar = this.el('laporan-toolbar');
        if (toolbar) toolbar.hidden = total === 0;
        const count = this.el('laporan-count');
        if (count) {
            count.textContent = this.query
                ? `Showing ${visible.length} of ${total} ${total === 1 ? 'report' : 'reports'}`
                : `${total} ${total === 1 ? 'report' : 'reports'}`;
        }
        const noMatch = this.el('laporan-no-match');
        if (noMatch) noMatch.hidden = !(total > 0 && visible.length === 0);
        this.el('laporan-list').replaceChildren(...visible.map((report) => this.row(report)));
    }

    async remove(report) {
        if (!this.confirm(`Delete report "${report.title}"? A deleted report cannot be restored.`)) return;
        const result = await this.controller.api.deleteSavedReport(report.id);
        if (!result || result.success === false) {
            this.setStatus((result && (result.error || result.detail)) || 'Could not delete the report.', true);
            return;
        }
        await this.load();
    }
}
