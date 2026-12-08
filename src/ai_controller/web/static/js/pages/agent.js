/* Agent page: edit the soul and the skills the worker reads. The server writes the files; this page only sends
 * the form. Nothing here refreshes on a timer, so what is being typed is never replaced behind the user's back.
 * Everything from the server goes on the page with textContent. */

const AGENT_NEW = '__new__';
const AGENT_NO_MANDATORY = 'Tanpa cek wajib, verdict tidak pernah diturunkan.';
const AGENT_OTHER = 'lainnya';

class AgentManager {
    constructor(controller) {
        this.controller = controller;
        this.data = null;
        this.tab = 'skills';
        this.selected = null; // a skill name, AGENT_NEW, or null
        this.draft = null; // what the skill form holds
        this.original = ''; // the draft as loaded, to know whether it changed
        this.soulText = '';
        this.soulOriginal = '';
        this.soulDigest = '';
        this.bound = false;
        this.busy = false;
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

    button(label, className, onClick) {
        const button = this.node('button', `btn btn-sm ${className}`, label);
        button.type = 'button';
        button.addEventListener('click', onClick);
        return button;
    }

    bind() {
        if (this.bound) return;
        this.bound = true;
        ['soul', 'skills'].forEach((tab) => {
            const button = this.el(`agent-tab-${tab}`);
            if (button) button.addEventListener('click', () => this.showTab(tab));
        });
        const soul = this.el('agent-soul-text');
        if (soul) soul.addEventListener('input', () => { this.soulText = soul.value; });
        const save = this.el('agent-soul-save');
        if (save) save.addEventListener('click', () => this.saveSoul());
        const history = this.el('agent-soul-history');
        if (history) history.addEventListener('click', () => this.showHistory('soul'));
        window.addEventListener('beforeunload', (event) => {
            if (!this.isDirty()) return;
            event.preventDefault();
            event.returnValue = '';
        });
    }

    isDirty() {
        const skill = this.draft !== null && JSON.stringify(this.draft) !== this.original;
        return skill || this.soulText !== this.soulOriginal;
    }

    /* Returns false when the user wants to stay. Called before leaving the page, a tab or a skill. */
    confirmLeave() {
        if (!this.isDirty()) return true;
        if (!window.confirm('Ada perubahan yang belum disimpan. Buang perubahan?')) return false;
        this.discard();
        return true;
    }

    discard() {
        this.soulText = this.soulOriginal;
        const soul = this.el('agent-soul-text');
        if (soul) soul.value = this.soulOriginal;
        if (this.selected === AGENT_NEW) this.selected = null;
        this.draft = this.selected ? this.draftFor(this.selected) : null;
        this.original = JSON.stringify(this.draft);
        if (this.data) this.renderSkills();
    }

    /* Called when the page is opened. Unsaved edits are kept as they are. */
    async load() {
        this.bind();
        if (this.data && this.isDirty()) return;
        await this.reload();
    }

    async reload() {
        const data = await this.controller.api.getAgent();
        if (!data || data.success === false) {
            this.fail((data && data.error) || 'Tidak bisa memuat file agent.');
            return;
        }
        this.data = data;
        this.soulText = this.soulOriginal = data.soul.text || '';
        this.soulDigest = data.soul.digest || '';
        const soul = this.el('agent-soul-text');
        if (soul) soul.value = this.soulText;
        if (!this.selected || (this.selected !== AGENT_NEW && !this.skill(this.selected))) {
            this.selected = data.skills.length ? data.skills[0].name : null;
        }
        this.draft = this.selected && this.selected !== AGENT_NEW ? this.draftFor(this.selected) : null;
        this.original = JSON.stringify(this.draft);
        this.clearStatus();
        if (data.soul.error) this.fail(data.soul.error);
        this.closePanels();
        this.renderTabs();
        this.renderSkills();
    }

    showTab(tab) {
        if (tab === this.tab || !this.confirmLeave()) return;
        this.tab = tab;
        this.clearStatus();
        this.closePanels();
        this.renderTabs();
    }

    renderTabs() {
        ['soul', 'skills'].forEach((tab) => {
            const button = this.el(`agent-tab-${tab}`);
            if (button) {
                button.className = `btn btn-sm ${tab === this.tab ? 'btn-primary' : 'btn-secondary'}`;
                button.setAttribute('aria-pressed', tab === this.tab ? 'true' : 'false');
            }
            const pane = this.el(`agent-pane-${tab}`);
            if (pane) pane.hidden = tab !== this.tab;
        });
    }

    // -- skills ------------------------------------------------------------
    skill(name) {
        return ((this.data && this.data.skills) || []).find((item) => item.name === name) || null;
    }

    draftFor(name) {
        const skill = this.skill(name);
        if (!skill) return null;
        const known = this.data.match_fields || [];
        return {
            name: skill.name,
            order: skill.order == null ? '' : String(skill.order),
            match: skill.match.map((row) => ({ field: row.field, pattern: row.pattern, custom: !known.includes(row.field) })),
            context: skill.context,
            checks: skill.checks.map((check) => ({ id: check.id, mandatory: check.mandatory, question: check.question })),
        };
    }

    select(name) {
        if (name === this.selected || !this.confirmLeave()) return;
        this.selected = name;
        if (name === AGENT_NEW) {
            this.draft = {
                name: '', order: '60', match: [{ field: 'name', pattern: '', custom: false }], context: '',
                checks: [{ id: '', mandatory: true, question: '' }],
            };
            this.original = JSON.stringify(this.draft);
        } else {
            this.draft = this.draftFor(name);
            this.original = JSON.stringify(this.draft);
        }
        this.clearStatus();
        this.closePanels();
        this.renderSkills();
    }

    renderSkills() {
        this.renderList();
        this.renderForm();
    }

    renderList() {
        const host = this.el('agent-skill-list');
        if (!host || !this.data) return;
        host.replaceChildren();
        this.data.skills.forEach((skill) => {
            const item = this.button('', `agent-skill ${skill.name === this.selected ? 'is-selected' : ''}`, () => this.select(skill.name));
            item.append(this.node('span', 'agent-order', skill.default ? '--' : String(skill.order == null ? '?' : skill.order)));
            item.append(this.node('span', 'agent-skill-name', skill.name));
            if (skill.error) item.append(this.node('span', 'agent-broken', 'rusak'));
            host.append(item);
        });
        host.append(this.button('+ Skill baru', `btn-secondary agent-new ${this.selected === AGENT_NEW ? 'is-selected' : ''}`, () => this.select(AGENT_NEW)));
        if ((this.data.deleted || []).length) {
            host.append(this.node('p', 'agent-label', 'Skill terhapus'));
            this.data.deleted.forEach((name) => {
                host.append(this.button(`${name} · Riwayat`, 'btn-secondary agent-deleted', () => this.showHistory(name)));
            });
        }
    }

    field(label, control, hint) {
        const wrap = this.node('label', 'agent-field');
        wrap.append(this.node('span', 'agent-label', label), control);
        if (hint) wrap.append(this.node('span', 'agent-hint', hint));
        return wrap;
    }

    input(value, onInput, options = {}) {
        const input = this.node('input', `agent-input ${options.className || ''}`);
        input.type = options.type || 'text';
        input.value = value;
        input.disabled = Boolean(options.disabled);
        if (options.placeholder) input.placeholder = options.placeholder;
        if (options.label) input.setAttribute('aria-label', options.label);
        input.addEventListener('input', () => onInput(input.value));
        return input;
    }

    renderForm() {
        const host = this.el('agent-skill-form');
        if (!host) return;
        host.replaceChildren();
        const draft = this.draft;
        if (!draft) {
            host.append(this.node('p', 'page-note', 'Pilih skill di kiri.'));
            return;
        }
        const isNew = this.selected === AGENT_NEW;
        const skill = isNew ? null : this.skill(this.selected);
        const isDefault = Boolean(skill && skill.default);

        if (skill && skill.error) {
            host.append(this.node('p', 'page-status is-error', skill.error));
            host.append(this.node('p', 'page-note', 'File ini rusak dan tidak bisa diedit lewat form. Hapus, atau pulihkan versi sebelumnya dari Riwayat.'));
            const actions = this.node('div', 'agent-actions');
            if (!isDefault) actions.append(this.button('Hapus', 'btn-danger', () => this.remove()));
            actions.append(this.button('Riwayat', 'btn-secondary', () => this.showHistory(skill.name)));
            host.append(actions);
            return;
        }

        const top = this.node('div', 'agent-row');
        top.append(this.field('Urutan', this.input(draft.order, (v) => { draft.order = v; }, { type: 'number', disabled: isDefault, className: 'agent-small' }), '1-99, kecil dicoba lebih dulu'));
        top.append(this.field('Nama', this.input(draft.name, (v) => { draft.name = v; }, { disabled: isDefault }), 'huruf kecil, angka, tanda -'));
        host.append(top);

        if (isDefault) {
            host.append(this.node('p', 'page-note', 'default dipakai kalau tidak ada skill lain yang cocok, jadi tidak punya kondisi.'));
        } else {
            host.append(this.matchEditor(draft));
        }

        const context = this.node('textarea', 'agent-input');
        context.rows = 4;
        context.value = draft.context;
        context.addEventListener('input', () => { draft.context = context.value; });
        host.append(this.field('Konteks', context, 'Penjelasan singkat tentang jenis alert ini.'));

        host.append(this.checkEditor(draft));

        const actions = this.node('div', 'agent-actions');
        actions.append(this.button('Simpan', 'btn-primary', () => this.saveSkill()));
        if (!isNew) {
            if (!isDefault) actions.append(this.button('Hapus', 'btn-danger', () => this.remove()));
            actions.append(this.button('Riwayat', 'btn-secondary', () => this.showHistory(this.selected)));
            actions.append(this.button('Lihat prompt', 'btn-secondary', () => this.showPrompt(this.selected)));
        }
        host.append(actions);
    }

    matchEditor(draft) {
        const box = this.node('div', 'agent-block');
        box.append(this.node('p', 'agent-label', 'Cocok jika salah satu'));
        draft.match.forEach((row, index) => {
            const line = this.node('div', 'agent-row');
            const select = this.node('select', 'agent-input');
            select.setAttribute('aria-label', 'Field alert');
            [...this.data.match_fields, AGENT_OTHER].forEach((name) => {
                const option = this.node('option', null, name);
                option.value = name;
                select.append(option);
            });
            select.value = row.custom ? AGENT_OTHER : row.field;
            select.addEventListener('change', () => {
                row.custom = select.value === AGENT_OTHER;
                row.field = row.custom ? '' : select.value;
                this.renderForm();
            });
            line.append(select);
            if (row.custom) line.append(this.input(row.field, (v) => { row.field = v; }, { placeholder: 'nama field', label: 'Nama field' }));
            line.append(this.input(row.pattern, (v) => { row.pattern = v; }, { placeholder: '*DLP*  (tanda * = apa saja)', label: 'Pola', className: 'agent-grow' }));
            line.append(this.button('×', 'btn-secondary', () => {
                draft.match.splice(index, 1);
                this.renderForm();
            }));
            box.append(line);
        });
        box.append(this.button('+ kondisi', 'btn-secondary agent-add', () => {
            draft.match.push({ field: 'name', pattern: '', custom: false });
            this.renderForm();
        }));
        box.append(this.node('p', 'agent-hint', 'Satu field hanya bisa dipakai sekali. Huruf besar dan kecil dianggap sama.'));
        return box;
    }

    checkEditor(draft) {
        const box = this.node('div', 'agent-block');
        box.append(this.node('p', 'agent-label', 'Daftar cek'));
        const warning = this.node('p', 'agent-warning', AGENT_NO_MANDATORY);
        const refresh = () => { warning.hidden = draft.checks.some((check) => check.mandatory); };
        const move = (from, to) => {
            if (to < 0 || to >= draft.checks.length) return;
            const [check] = draft.checks.splice(from, 1);
            draft.checks.splice(to, 0, check);
            this.renderForm();
        };
        draft.checks.forEach((check, index) => {
            const line = this.node('div', 'agent-row agent-check');
            const must = this.node('label', 'agent-must');
            const tick = this.node('input');
            tick.type = 'checkbox';
            tick.checked = check.mandatory;
            tick.addEventListener('change', () => {
                check.mandatory = tick.checked;
                refresh();
            });
            must.append(tick, this.node('span', null, 'wajib'));
            line.append(must);
            line.append(this.input(check.id, (v) => { check.id = v; }, { placeholder: 'id', label: 'Id cek', className: 'agent-id' }));
            line.append(this.input(check.question, (v) => { check.question = v; }, { placeholder: 'Pertanyaan yang harus dijawab agent', label: 'Pertanyaan', className: 'agent-grow' }));
            line.append(this.button('↑', 'btn-secondary', () => move(index, index - 1)));
            line.append(this.button('↓', 'btn-secondary', () => move(index, index + 1)));
            line.append(this.button('×', 'btn-secondary', () => {
                draft.checks.splice(index, 1);
                this.renderForm();
            }));
            box.append(line);
        });
        box.append(this.button('+ cek', 'btn-secondary agent-add', () => {
            draft.checks.push({ id: '', mandatory: false, question: '' });
            this.renderForm();
        }));
        refresh();
        box.append(warning);
        return box;
    }

    payload() {
        const draft = this.draft;
        const skill = this.selected === AGENT_NEW ? null : this.skill(this.selected);
        const isDefault = Boolean(skill && skill.default);
        const order = String(draft.order).trim();
        return {
            name: draft.name.trim(),
            order: isDefault || order === '' || !Number.isInteger(Number(order)) ? null : Number(order),
            match: isDefault ? [] : draft.match.map((row) => ({ field: row.field.trim(), pattern: row.pattern })),
            context: draft.context,
            checks: draft.checks.map((check) => ({ id: check.id.trim(), mandatory: check.mandatory, question: check.question })),
        };
    }

    // -- changes -----------------------------------------------------------
    /* Run one change. Refused: the message is shown and everything typed stays. */
    async change(request, selectAfter) {
        if (this.busy) return false;
        this.busy = true;
        try {
            const result = await request();
            if (!result || result.success === false) {
                this.fail((result && result.error) || 'Perubahan ditolak.');
                return false;
            }
            // What was typed is now saved: the reload must not count it as unsaved.
            this.draft = null;
            this.original = JSON.stringify(null);
            this.soulText = this.soulOriginal;
            if (selectAfter !== undefined) this.selected = selectAfter === null ? null : selectAfter || result.target;
            await this.reload();
            if (window.toast) window.toast.success('Tersimpan. Berlaku di triase berikutnya.', { key: 'agent-saved' });
            return true;
        } finally {
            this.busy = false;
        }
    }

    async saveSoul() {
        const body = { text: this.soulText, digest: this.soulDigest };
        await this.change(() => this.controller.api.saveSoul(body));
    }

    async saveSkill() {
        const body = this.payload();
        if (this.selected === AGENT_NEW) {
            await this.change(() => this.controller.api.createSkill(body), '');
            return;
        }
        const name = this.selected;
        const digest = this.skill(name).digest;
        await this.change(() => this.controller.api.updateSkill(name, { ...body, digest }), '');
    }

    async remove() {
        const name = this.selected;
        if (!window.confirm(`Hapus skill ${name}? Versinya tetap ada di riwayat dan bisa dipulihkan.`)) return;
        const digest = this.skill(name).digest;
        await this.change(() => this.controller.api.deleteSkill(name, digest), null);
    }

    // -- history and prompt ------------------------------------------------
    closePanels() {
        ['agent-history', 'agent-prompt'].forEach((id) => {
            const panel = this.el(id);
            if (panel) {
                panel.replaceChildren();
                panel.hidden = true;
            }
        });
    }

    panel(id, title) {
        this.closePanels();
        const panel = this.el(id);
        panel.hidden = false;
        const head = this.node('div', 'agent-panel-head');
        head.append(this.node('h3', null, title), this.button('Tutup', 'btn-secondary', () => this.closePanels()));
        panel.append(head);
        return panel;
    }

    async showPrompt(name) {
        const result = await this.controller.api.getSkillPrompt(name);
        if (!result || result.success === false) {
            this.fail((result && result.error) || 'Tidak bisa memuat prompt.');
            return;
        }
        const panel = this.panel('agent-prompt', `Prompt untuk ${name}`);
        panel.append(this.node('p', 'agent-hint', 'Dari versi yang tersimpan. Bagian awal adalah aturan tetap yang tidak bisa diedit.'));
        panel.append(this.node('pre', 'agent-pre', result.prompt));
    }

    async showHistory(target) {
        const result = await this.controller.api.getAgentHistory(target);
        if (!result || result.success === false) {
            this.fail((result && result.error) || 'Tidak bisa memuat riwayat.');
            return;
        }
        const panel = this.panel('agent-history', `Riwayat ${target}`);
        if (!(result.versions || []).length) {
            panel.append(this.node('p', 'page-note', 'Belum ada versi lama.'));
            return;
        }
        const view = this.node('pre', 'agent-pre');
        view.hidden = true;
        const list = this.node('ul', 'agent-versions');
        result.versions.forEach((item) => {
            const line = this.node('li');
            line.append(this.node('span', null, item.saved_at), this.node('code', null, item.digest));
            line.append(this.button('Lihat', 'btn-secondary', () => this.showVersion(target, item.version, view)));
            line.append(this.button('Pulihkan', 'btn-secondary', () => this.restore(target, item)));
            list.append(line);
        });
        panel.append(list, view);
    }

    async showVersion(target, version, view) {
        const result = await this.controller.api.getAgentVersion(target, version);
        view.hidden = false;
        view.textContent = result && result.success !== false ? result.text : (result && result.error) || 'Tidak bisa memuat versi.';
    }

    async restore(target, item) {
        const lost = this.isDirty() ? ' Perubahan yang belum disimpan akan hilang.' : '';
        if (!window.confirm(`Pulihkan ${target} ke versi ${item.saved_at}? Versi sekarang disimpan ke riwayat.${lost}`)) return;
        await this.change(() => this.controller.api.restoreAgentVersion(target, item.version), target === 'soul' ? undefined : '');
    }

    // -- status ------------------------------------------------------------
    clearStatus() {
        const status = this.el('agent-status');
        if (!status) return;
        status.replaceChildren();
        status.hidden = true;
        status.classList.remove('is-error');
    }

    fail(message) {
        const status = this.el('agent-status');
        if (!status) return;
        status.replaceChildren(this.node('span', null, message));
        status.hidden = false;
        status.classList.add('is-error');
        // The file changed somewhere else: offer to read it again (what was typed is dropped only if the user agrees).
        if (String(message).includes('muat ulang')) {
            status.append(this.button('Muat ulang', 'btn-secondary agent-reload', async () => {
                if (this.confirmLeave()) await this.reload();
            }));
        }
        status.scrollIntoView({ block: 'nearest' });
    }
}
