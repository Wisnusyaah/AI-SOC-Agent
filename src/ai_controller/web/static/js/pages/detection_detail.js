/* The detail panel of the Detection page. Verdict and next steps come first; the alert itself,
 * NGSIEM search, hash lookups and what the agent did are one tab away. Every value from Falcon or the model is
 * put on the page with textContent. Labels and constants shared with the list are in detections.js. */

const DET_TABS = [['checks', 'Checks'], ['alert', 'Alert'], ['ngsiem', 'NGSIEM'], ['intel', 'Intel hash'], ['trace', 'Agent trace']];

/* The draft incident report of the incident this alert belongs to, on its own page. */
function detReportUrl(detectionId) {
    return `/report?detection=${encodeURIComponent(detectionId)}`;
}

/* What still lacks proof comes first: mandatory checks, then the others, then the proven ones. */
function detOrderChecks(checks) {
    const rank = (check) => (check.status === 'counted' ? 2 : check.mandatory ? 0 : 1);
    return checks
        .map((check, index) => ({ check, index }))
        .sort((a, b) => rank(a.check) - rank(b.check) || a.index - b.index)
        .map((entry) => entry.check);
}

class DetectionDetail {
    constructor(page) {
        this.page = page;
        this.shownId = null;
        this.tab = 'checks';
        this.answerOpen = false;
    }

    node(tag, className, text) {
        return this.page.node(tag, className, text);
    }

    /* Called on every refresh: the chosen tab, the scroll position and the focused tab stay as they were. */
    render(host, detail) {
        const selected = this.page.selectedId;
        let top = host.scrollTop;
        if (this.shownId !== selected) {
            this.shownId = selected;
            this.tab = 'checks';
            this.answerOpen = false;
            top = 0;
        }
        const focused = host.contains(document.activeElement) ? document.activeElement.dataset.detTab : null;
        host.replaceChildren();
        host.classList.toggle('has-selection', Boolean(selected));
        if (!selected) return;
        if (!detail) {
            host.append(this.node('p', 'page-note', 'Loading…'));
            return;
        }
        if (detail.error) {
            host.append(this.node('p', 'page-status is-error', detail.error));
            return;
        }
        host.append(this.header(detail), this.tabs(host, detail));
        const body = this.node('div', 'det-tab-body');
        body.setAttribute('role', 'tabpanel');
        if (this.tab === 'alert') this.alertTab(body, detail);
        else if (this.tab === 'ngsiem') this.ngsiemTab(body, detail);
        else if (this.tab === 'intel') this.intelTab(body, detail);
        else if (this.tab === 'trace') this.traceTab(body, detail);
        else this.checksTab(body, detail);
        host.append(body);
        host.scrollTop = top;
        if (focused) {
            const button = host.querySelector(`[data-det-tab="${focused}"]`);
            if (button) button.focus({ preventScroll: true });
        }
    }

    header(detail) {
        const payload = detail.payload || {};
        const head = this.node('div', 'det-detail-head');
        const badges = this.node('div', 'det-detail-badges');
        badges.append(this.page.severityBadge(detail.severity));
        if (detail.finding) badges.append(this.page.verdictBadge(detail.finding.verdict));
        head.append(badges);
        head.append(this.node('h3', null, detail.description || detail.id));
        head.append(this.node('p', 'page-caption', `Host ${payload.hostname || detail.endpoint_id || '—'} · ${detWhen(detail.created_at)}`));
        const close = this.node('button', 'btn btn-secondary btn-sm det-close', 'Close');
        close.type = 'button';
        close.addEventListener('click', () => this.page.closeDetail());
        head.append(close);
        const report = this.node('a', 'btn btn-secondary btn-sm det-report', 'Create report');
        report.href = detReportUrl(detail.id);
        report.target = '_blank';
        report.rel = 'noopener';
        head.append(report);
        if (detail.duplicate_of) {
            head.append(this.node('p', 'det-note', `This alert repeats ${detail.duplicate_of}. It is never triaged on its own.`));
        }
        return head;
    }

    tabs(host, detail) {
        const bar = this.node('div', 'det-tabs');
        bar.setAttribute('role', 'tablist');
        const finding = detail.finding;
        DET_TABS.forEach(([id, label]) => {
            const count = id === 'checks' && finding && finding.checks_total ? ` ${finding.checks_answered}/${finding.checks_total}` : '';
            const button = this.node('button', `det-tab${id === this.tab ? ' is-active' : ''}`, label + count);
            button.type = 'button';
            button.dataset.detTab = id;
            button.setAttribute('role', 'tab');
            button.setAttribute('aria-selected', id === this.tab ? 'true' : 'false');
            button.addEventListener('click', () => {
                this.tab = id;
                host.scrollTop = 0;
                this.render(host, this.page.detail);
                const next = host.querySelector(`[data-det-tab="${id}"]`);
                if (next) next.focus({ preventScroll: true });
            });
            bar.append(button);
        });
        return bar;
    }

    // -- checks tab --------------------------------------------------------
    checksTab(host, detail) {
        const finding = detail.finding;
        if (!finding) {
            host.append(this.node('p', 'page-note', 'The agent has not triaged this alert yet.'));
            // A run that used up its attempts is not retried on its own.
            if ((detail.triage || {}).state === 'failed') host.append(this.triageAgainButton(detail, 'Retry triage'));
        } else if (finding.checks_total) {
            this.renderAssessment(host, detail, finding);
        } else {
            this.renderPlainFinding(host, detail, finding);
        }

        const history = detail.history || [];
        if (history.length) {
            const list = this.node('ul', 'det-history');
            history.forEach((old) => {
                list.append(this.node('li', null, `${DET_VERDICT_LABEL[old.verdict] || old.verdict}, ${detEvidenceCoverage(old)} · ${detWhen(old.created_at)}`));
            });
            host.append(this.section('Earlier findings', list));
        }
    }

    /* The verdict, how many checks are proven, and why it was lowered if it was. */
    verdictCard(finding) {
        const card = this.node('div', `det-verdict verdict-${finding.verdict}`);
        const row = this.node('div', 'det-verdict-row');
        const ring = this.node('div', 'det-ring');
        ring.style.setProperty('--ring', String(finding.percent || 0));
        ring.setAttribute('aria-hidden', 'true');
        ring.append(this.node('span', null, `${finding.percent || 0}%`));
        const words = this.node('div');
        words.append(this.node('strong', 'det-verdict-name', DET_VERDICT_LABEL[finding.verdict] || finding.verdict));
        words.append(this.node('p', 'det-verdict-count', detEvidenceCoverage(finding)));
        row.append(ring, words);
        card.append(row, this.section('Ringkasan', this.node('p', 'det-text', finding.summary)));
        if (finding.verdict_note) card.append(this.node('p', 'det-warning', finding.verdict_note));
        card.append(this.node('p', 'det-note', DET_PERCENT_HELP));
        return card;
    }

    /* A finding with checks: verdict, advice, each check with its quote, then the rest. */
    renderAssessment(host, detail, finding) {
        host.append(this.verdictCard(finding));
        host.append(this.recommendations('Rekomendasi', finding, DET_REC_LABEL_ID,
            'Belum ada rekomendasi.', 'Saran untuk analis. Agent hanya bisa membaca, tidak ada yang dijalankan otomatis.'));

        const checks = this.node('ul', 'det-checks');
        detOrderChecks(finding.checks || []).forEach((check) => {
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

        const extra = this.node('ul', 'det-checks');
        (finding.extra_findings || []).forEach((found) => {
            const item = this.node('li', `det-check is-${found.verified ? 'counted' : 'unverified'}`);
            item.append(this.node('p', 'det-text', found.finding));
            if (found.quote) item.append(this.node('code', 'det-quote', found.quote));
            if (!found.verified) item.append(this.node('span', 'det-check-state', 'kutipan tidak ditemukan'));
            extra.append(item);
        });
        if ((finding.extra_findings || []).length) host.append(this.section('Temuan lain', extra));

        const assessment = finding.assessment || {};
        const grid = this.node('dl', 'det-facts');
        const add = (label, value) => {
            grid.append(this.node('dt', null, label));
            grid.append(this.node('dd', null, value || '—'));
        };
        add('Apa yang terjadi', assessment.what_happened);
        const ruleFit = assessment.rule_fit || {};
        const ruleFitLabel = {
            matches: 'Sesuai dengan rule',
            mismatch: 'Tidak sesuai dengan rule',
            unclear: 'Belum cukup bukti',
        };
        add('Kecocokan rule', ruleFitLabel[ruleFit.status] || ruleFit.status);
        add('Dasar kecocokan rule', ruleFit.reason);
        add('Izin', assessment.authorization);
        add('Dampak', assessment.impact);
        add('Belum diketahui', (assessment.unknowns || []).join('; '));
        host.append(this.section('Assessment', grid));

        if (finding.skill) host.append(this.node('p', 'page-note det-run', `Skill: ${finding.skill} (${finding.skill_hash || '—'})`));
        host.append(this.privacyChips(finding), this.triageAgainButton(detail));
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
        const recs = this.node('ol', 'det-recs');
        (finding.recommendations || []).forEach((rec) => {
            const row = this.node('li', 'det-rec');
            row.append(this.node('span', `det-kind kind-${rec.kind}`, labels[rec.kind] || rec.kind));
            row.append(this.node('span', 'det-text', rec.detail));
            recs.append(row);
        });
        const block = this.section(title, (finding.recommendations || []).length ? recs : this.node('p', 'page-note', empty));
        block.append(this.node('p', 'page-note det-footnote', footnote));
        return block;
    }

    // -- alert tab ---------------------------------------------------------
    alertTab(host, detail) {
        host.append(this.section('Status', this.statuses(detail)));
        const chain = this.processChain(detail.payload || {});
        if (chain) host.append(this.section('Process chain', chain));
        host.append(this.section('Alert', this.facts(detail, detail.payload || {})));
        const id = this.node('p', 'page-note det-id');
        id.append(document.createTextNode('Falcon composite ID '), this.node('code', null, detail.id));
        host.append(id);
    }

    /* Grandparent, parent, then the process that raised the alert. Alerts stored before the names were kept
     * have none, and then there is no chain to draw. */
    processChain(payload) {
        const ancestors = [['grandparent', payload.grandparent], ['parent', payload.parent]]
            .filter(([, process]) => process && process.name);
        if (!ancestors.length) return null;
        const list = this.node('ol', 'det-chain');
        const add = (name, role, last) => {
            const item = this.node('li', last ? 'is-alert' : null);
            item.append(this.node('code', null, name), this.node('span', null, role));
            list.append(item);
        };
        ancestors.forEach(([role, process]) => add(process.name, role, false));
        add((payload.process || {}).name || 'unknown process', 'raised the alert', true);
        return list;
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
        line('Agent:', finding ? `${DET_VERDICT_LABEL[finding.verdict] || finding.verdict}, ${detEvidenceCoverage(finding)}` : 'not triaged yet', repeats);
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

    // -- intel tab ---------------------------------------------------------
    intelTab(host, detail) {
        const items = (detail.finding || {}).intel;
        if (!Array.isArray(items) || !items.length) {
            host.append(this.node('p', 'page-note', 'No hash lookups are stored for this alert.'));
            return;
        }
        this.renderIntel(host, detail.finding);
        host.append(this.node('p', 'page-note det-footnote', '"Not found" or "clean" never counts as proof that a file is allowed.'));
    }

    // -- NGSIEM tab --------------------------------------------------------
    ngsiemTab(host, detail) {
        const finding = detail.finding || {};
        const search = finding.ngsiem;
        if (!search) {
            host.append(this.node('p', 'page-note', 'No NGSIEM search record is stored for this alert.'));
            return;
        }

        host.append(this.node('p', 'page-note', `Search status: ${search.status || 'unknown'}`));
        if (search.query_fallback) {
            const fallbackNote = search.query_fallback_status === 'complete'
                ? 'The filtered query returned no events; NGSIEM was retried with endpoint-only scope.'
                : 'The filtered query returned no events; an endpoint-only retry was attempted.';
            host.append(this.node('p', 'page-note', fallbackNote));
        } else if (search.query_source === 'llm' && search.query) {
            host.append(this.node('p', 'page-note', 'CQL proposed by the triage LLM and validated by the backend.'));
        }
        if (search.error) host.append(this.node('p', 'page-status is-error', search.error));
        if (search.reason) host.append(this.node('p', 'page-note', search.reason));
        if (search.repository) host.append(this.node('p', 'page-note', `NGSIEM repository: ${search.repository}`));
        if (search.query) {
            const query = document.createElement('details');
            query.className = 'det-answer';
            const summary = this.node('summary', null, 'CQL query');
            const code = document.createElement('pre');
            code.textContent = String(search.query);
            query.append(summary, code);
            host.append(query);
        }
        if (search.start || search.end) {
            host.append(this.node('p', 'page-note', `Time range: ${search.start || '—'} to ${search.end || '—'}`));
        }
        if (search.event_count != null) {
            host.append(this.node('p', 'page-note', `Events matched: ${search.event_count}`));
        }
        if (search.costs && Object.keys(search.costs).length) {
            host.append(this.node('p', 'page-note', `Query costs: ${JSON.stringify(search.costs)}`));
        }
        if (Array.isArray(search.warnings) && search.warnings.length) {
            host.append(this.node('p', 'page-note', `Warnings: ${search.warnings.map(String).join('; ')}`));
        }

        const events = Array.isArray(search.events) ? search.events : [];
        if (!events.length) {
            host.append(this.node('p', 'page-note', 'No matching telemetry events were returned.'));
            return;
        }
        const list = this.node('ol', 'det-list');
        events.forEach((event, index) => {
            const details = document.createElement('details');
            details.className = 'det-answer';
            const summary = this.node('summary', null, `Event ${index + 1}`);
            const pre = document.createElement('pre');
            pre.textContent = JSON.stringify(event, null, 2);
            details.append(summary, pre);
            const item = this.node('li');
            item.append(details);
            list.append(item);
        });
        host.append(this.section('Telemetry events', list));
        if (search.events_truncated) {
            host.append(this.node('p', 'page-note det-footnote', 'Only a bounded subset of matching events is stored.'));
        }
    }

    /* What the intel sources said about the file hashes, as the model was shown it. Text only. */
    renderIntel(host, finding) {
        const list = this.node('ul', 'det-checks');
        finding.intel.forEach((item) => {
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

    // -- trace tab ---------------------------------------------------------
    traceTab(host, detail) {
        const finding = detail.finding;
        if (!finding) {
            host.append(this.node('p', 'page-note', 'The agent has not triaged this alert yet.'));
            return;
        }
        this.renderRun(host, finding);
        host.append(this.privacyChips(finding));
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
        answer.open = this.answerOpen;
        answer.addEventListener('toggle', () => { this.answerOpen = answer.open; });
        answer.append(this.node('summary', null, "The model's full answer"));
        answer.append(this.node('pre', null, finding.answer || ''));
        host.append(answer);
    }

    // -- shared ------------------------------------------------------------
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
            const result = await this.page.controller.api.retriageDetection(detail.id);
            button.disabled = false;
            if (!result || result.success === false) {
                this.page.fail((result && (result.error || result.detail)) || 'Could not queue the alert again.');
                return;
            }
            this.page.clearStatus();
            if (window.toast) window.toast.success('Queued. It is triaged once the worker is running.', { key: 'detection-again' });
            this.page.load({ quiet: true });
        });
        return button;
    }

    section(title, content) {
        const block = this.node('section', 'det-section');
        block.append(this.node('h4', null, title), content);
        return block;
    }
}
