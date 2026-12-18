/* The draft alert report page. Lists the alerts that go together, asks for the report once, shows it for
 * correction, keeps the corrections saved and prints it. Every value from Falcon or the model is put on the page
 * with textContent. */

const SAVE_DELAY_MS = 1500;

class IncidentReportPage {
    /* `env` lets a test replace the clock, the timers and the dialogs. */
    constructor(doc, api, detectionId, reportId = null, env = {}) {
        this.doc = doc;
        this.api = api;
        this.detectionId = detectionId;
        this.reportId = reportId;
        this.timers = env.timers || { set: (fn, ms) => setTimeout(fn, ms), clear: (id) => clearTimeout(id) };
        this.onSaved = env.onSaved || (() => {});
        this.confirm = env.confirm || ((question) => window.confirm(question));
        this.now = env.now || (() => new Date());
        this.report = null;
        this.bindings = [];
        this.dirty = false;
        this.saving = null;
        this.timer = null;
        this.busy = false;
        this.boxes = [];
    }

    el(id) {
        return this.doc.getElementById(id);
    }

    node(tag, className, text) {
        const node = this.doc.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    /* A piece of text the analyst may correct. `apply` copies what is on the page back into the report. */
    editable(tag, text, apply) {
        const node = this.node(tag, null, text);
        node.setAttribute('contenteditable', 'plaintext-only');
        node.addEventListener('input', () => this.touch());
        this.bindings.push(() => apply(node.textContent));
        return node;
    }

    status(text, isError = false) {
        const line = this.el('report-status');
        line.hidden = !text;
        line.textContent = text;
        line.className = isError ? 'report-status is-error' : 'report-status';
    }

    saveState(text, isError = false) {
        const state = this.el('report-save-state');
        state.textContent = text;
        state.className = isError ? 'report-save-state is-error' : 'report-save-state';
    }

    redoUrl() {
        return `/report?detection=${encodeURIComponent(this.detectionId || '')}`;
    }

    // -- choosing the alerts ---------------------------------------------------
    async load() {
        if (this.reportId) {
            await this.open();
            return;
        }
        this.status('Loading alerts…');
        try {
            const data = await this.api.options(this.detectionId);
            this.renderPicker(data);
            this.status(data.refreshed ? '' : 'Could not read the alerts from Falcon again; using the stored data.');
        } catch (error) {
            this.status(error.message || 'Could not load the alerts.', true);
        }
    }

    alertRow(row, box) {
        const item = this.node('li');
        const label = this.node(box ? 'label' : 'div', 'report-alert');
        if (box) label.append(box);
        const severity = String(row.severity || '').toLowerCase();
        label.append(
            this.node('span', `report-sev is-${severity || 'none'}`, row.severity || '—'),
            this.node('span', 'report-alert-text', row.description || row.id),
            this.node('span', 'report-alert-meta', `${row.time}${row.triaged ? '' : ' · not triaged'}`),
        );
        item.append(label);
        return item;
    }

    renderPicker(data) {
        this.el('report-members').replaceChildren(...(data.members || []).map((row) => this.alertRow(row, null)));
        this.boxes = [];
        const related = (data.related || []).map((row) => {
            const box = this.node('input');
            box.type = 'checkbox';
            box.value = row.id;
            this.boxes.push(box);
            return this.alertRow(row, box);
        });
        this.el('report-related').replaceChildren(...related);
        this.el('report-related-summary').textContent = `Possibly related (same host, ±24 hours): ${related.length} ${related.length === 1 ? 'alert' : 'alerts'}`;
        this.el('report-related-box').hidden = !related.length;
        this.el('report-picker').hidden = false;
    }

    async generate() {
        if (this.busy) return; // one AI call at a time
        this.busy = true;
        const button = this.el('report-make');
        button.disabled = true;
        this.status('Writing the report… this can take up to 2 minutes.');
        try {
            const extra = this.boxes.filter((box) => box.checked).map((box) => box.value);
            const data = await this.api.create(this.detectionId, extra);
            this.reportId = data.saved && data.id ? data.id : null;
            this.render(data.document);
            if (this.reportId) {
                this.onSaved(this.reportId);
                this.saveState('Saved');
            } else {
                this.saveState('Not saved: the report could not be stored in the database. Save it as PDF now.', true);
            }
            this.el('report-picker').hidden = true;
            this.status('');
        } catch (error) {
            this.status(error.message || 'Could not create the report.', true);
        } finally {
            this.busy = false;
            button.disabled = false;
        }
    }

    // -- a saved report ------------------------------------------------------------
    async open() {
        this.status('Opening report…');
        try {
            const data = await this.api.open(this.reportId);
            this.detectionId = data.report.detection_id;
            this.el('report-picker').hidden = true;
            this.render(data.report.document);
            this.saveState('Saved');
            this.status('');
        } catch (error) {
            this.el('report-sheet').hidden = true;
            this.status(error.message || 'Could not open the report.', true);
        }
    }

    async remove() {
        if (!this.reportId) return;
        if (!this.confirm('Delete this report? A deleted report cannot be restored.')) return;
        try {
            await this.api.remove(this.reportId);
        } catch (error) {
            this.status(error.message || 'Could not delete the report.', true);
            return;
        }
        this.reportId = null;
        this.dirty = false;
        if (this.timer !== null) this.timers.clear(this.timer);
        this.timer = null;
        for (const id of ['report-sheet', 'report-print', 'report-copy', 'report-redo', 'report-delete']) this.el(id).hidden = true;
        this.saveState('');
        this.el('report-heading').textContent = 'Draft alert report';
        this.status('Report deleted.');
    }

    // -- keeping corrections ---------------------------------------------------------
    /* The report with the text that is on the page now. */
    collect() {
        this.bindings.forEach((apply) => apply());
        return this.report;
    }

    touch() {
        if (!this.reportId) return; // nothing is stored for this report, so there is nothing to keep up to date
        this.dirty = true;
        this.saveState('Not saved yet…');
        if (this.timer !== null) this.timers.clear(this.timer);
        this.timer = this.timers.set(() => this.save(), SAVE_DELAY_MS);
    }

    async save() {
        this.timer = null;
        if (this.saving) {
            try { await this.saving; } catch (error) { /* reported by the save that failed */ }
        }
        if (!this.reportId || !this.dirty) return;
        this.dirty = false;
        this.saveState('Saving…');
        this.saving = this.api.save(this.reportId, JSON.parse(JSON.stringify(this.collect())));
        try {
            await this.saving;
            if (!this.dirty) {
                const at = this.now();
                const clock = `${String(at.getHours()).padStart(2, '0')}:${String(at.getMinutes()).padStart(2, '0')}`;
                this.saveState(`Saved ${clock}`);
            }
        } catch (error) {
            this.dirty = true;
            this.saveState(`Not saved: ${error.message || 'could not save'}`, true);
        } finally {
            this.saving = null;
        }
    }

    /* The tab is closing: send what is still waiting. */
    flush() {
        if (!this.reportId || !this.dirty) return;
        if (this.timer !== null) this.timers.clear(this.timer);
        this.timer = null;
        this.dirty = false;
        this.api.saveOnLeave(this.reportId, JSON.parse(JSON.stringify(this.collect())));
    }

    // -- copying the draft as plain text -----------------------------------------------
    toPlainText() {
        const report = this.collect();
        if (!report) return '';
        const lines = [report.title || 'Draft alert report'];
        if (report.notice) lines.push('', report.notice);
        (report.sections || []).forEach((section) => {
            lines.push('', `${section.number}. ${section.title}`);
            (section.blocks || []).forEach((block) => {
                if (block.type === 'list') {
                    (block.items || []).forEach((item) => lines.push(`- ${item}`));
                } else if (block.type === 'table') {
                    if (Array.isArray(block.head) && block.head.length) {
                        lines.push(block.head.join(' | '));
                    }
                    (block.rows || []).forEach((cells) => lines.push(cells.join(' | ')));
                } else if (block.text) {
                    lines.push(block.text);
                }
            });
        });
        return lines.join('\n').trim();
    }

    async copyText() {
        const text = this.toPlainText();
        if (!text) return;
        const button = this.el('report-copy');
        try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(text);
            } else {
                const area = this.doc.createElement('textarea');
                area.value = text;
                this.doc.body.appendChild(area);
                area.select();
                this.doc.execCommand('copy');
                area.remove();
            }
            if (button) {
                button.textContent = 'Copied';
                setTimeout(() => { button.textContent = 'Copy text'; }, 1600);
            }
        } catch (error) {
            this.status('Could not copy the report to the clipboard.', true);
        }
    }

    // -- showing the report ------------------------------------------------------------
    block(block) {
        if (block.type === 'list') {
            const list = this.node('ul');
            list.append(...block.items.map((item, i) => this.editable('li', item, (text) => { block.items[i] = text; })));
            return list;
        }
        if (block.type === 'table') {
            const table = this.node('table', block.widths ? 'report-fixed' : null);
            if (block.widths) {
                const columns = this.node('colgroup');
                columns.append(...block.widths.map((width) => {
                    const column = this.node('col');
                    column.style.width = width;
                    return column;
                }));
                table.append(columns);
            }
            const head = this.node('thead');
            const headRow = this.node('tr');
            headRow.append(...block.head.map((name) => this.node('th', null, name)));
            head.append(headRow);
            const body = this.node('tbody');
            block.rows.forEach((cells, r) => {
                const row = this.node('tr');
                row.append(...cells.map((cell, c) => this.editable('td', cell, (text) => { block.rows[r][c] = text; })));
                body.append(row);
            });
            table.append(head, body);
            return table;
        }
        return this.editable('p', block.text, (text) => { block.text = text; });
    }

    render(report) {
        this.report = report;
        this.bindings = [];
        const parts = [this.node('h1', null, report.title)];
        if (report.notice) parts.push(this.node('p', 'report-notice', report.notice));
        (report.sections || []).forEach((section) => {
            const level = Math.min(section.number.split('.').length + 1, 4);
            parts.push(this.node(`h${level}`, null, `${section.number}. ${section.title}`));
            section.blocks.forEach((block) => parts.push(this.block(block)));
        });
        this.el('report-doc').replaceChildren(...parts);
        this.el('report-heading').textContent = report.title;
        this.el('report-sheet').hidden = false;
        this.el('report-print').hidden = false;
        const copy = this.el('report-copy');
        if (copy) copy.hidden = false;
        this.el('report-delete').hidden = !this.reportId;
        const redo = this.el('report-redo');
        redo.href = this.redoUrl();
        redo.hidden = !this.detectionId;
        this.doc.title = `DRAF - ${report.title}`; // the browser offers this as the PDF's file name
    }
}

if (typeof window !== 'undefined') {
    const call = async (url, options = {}) => {
        const response = await fetch(url, { credentials: 'same-origin', ...options });
        if (response.status === 401) {
            window.location.href = '/login';
            throw new Error('Your session has expired. Please sign in again.');
        }
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `HTTP ${response.status}`);
        return data;
    };
    const asJson = (method, body, extra = {}) => ({
        method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), ...extra,
    });
    const reportUrl = (id) => `/api/incident-report/${encodeURIComponent(id)}`;
    const savedUrl = (id) => `/api/saved-reports/${encodeURIComponent(id)}`;
    const api = {
        options: (id) => call(reportUrl(id)),
        create: (id, extraIds) => call(reportUrl(id), asJson('POST', { extra_ids: extraIds })),
        open: (id) => call(savedUrl(id)),
        save: (id, report) => call(savedUrl(id), asJson('PUT', { document: report })),
        saveOnLeave: (id, report) => { fetch(savedUrl(id), asJson('PUT', { document: report }, { keepalive: true, credentials: 'same-origin' })); },
        remove: (id) => call(savedUrl(id), { method: 'DELETE' }),
    };
    const params = new URLSearchParams(window.location.search);
    const detectionId = params.get('detection');
    const reportId = params.get('id');
    const page = new IncidentReportPage(document, api, detectionId, reportId, {
        onSaved: (id) => window.history.replaceState(null, '', `/report?id=${encodeURIComponent(id)}`),
    });
    document.getElementById('report-make').addEventListener('click', () => page.generate());
    const copyBtn = document.getElementById('report-copy');
    if (copyBtn) copyBtn.addEventListener('click', () => page.copyText());
    document.getElementById('report-print').addEventListener('click', () => window.print());
    document.getElementById('report-delete').addEventListener('click', () => page.remove());
    window.addEventListener('pagehide', () => page.flush());
    if (detectionId || reportId) page.load();
    else page.status('Open a report from the Alert Reports menu, or with the Create report button in an alert\'s detail.', true);
}
