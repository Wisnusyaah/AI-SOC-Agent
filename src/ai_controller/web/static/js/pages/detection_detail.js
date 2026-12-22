/* The detail panel of the Detection page. Verdict and next steps come first; the alert itself,
 * NGSIEM search, hash lookups and what the agent did are one tab away. Every value from Falcon or the model is
 * put on the page with textContent. Labels and constants shared with the list are in detections.js. */

const DET_TABS = [['checks', 'Checks'], ['alert', 'Alert'], ['ngsiem', 'NGSIEM'], ['intel', 'Intel & CTI'], ['trace', 'Agent trace']];
const DET_IOC_SKIP_DOMAINS = new Set(['exe', 'dll', 'sys', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'sh', 'py', 'tmp', 'log', 'txt', 'dat', 'dmp', 'json', 'xml', 'yml', 'yaml', 'ini', 'cfg', 'conf', 'csv', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'zip', 'tar', 'gz', 'dmg', 'pkg', 'app', 'plist', 'local', 'lan', 'internal']);
const DET_IOC_SKIP_IPS = new Set(['0.0.0.0', '127.0.0.1', '255.255.255.255']);

function detCopyToClipboard(value, button, label) {
    const text = String(value || '');
    if (!text) return;
    const done = () => {
        if (button) {
            const prev = button.dataset.copyLabel || button.textContent;
            button.dataset.copyLabel = prev;
            button.textContent = 'Copied';
            button.classList.add('is-copied');
            clearTimeout(button._copyTimer);
            button._copyTimer = setTimeout(() => {
                button.textContent = prev;
                button.classList.remove('is-copied');
            }, 1400);
        }
        if (window.toast) window.toast.success(`Copied ${label || 'IOC'}`, { key: 'det-ioc-copy' });
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(() => detCopyFallback(text, done));
    } else {
        detCopyFallback(text, done);
    }
}

function detCopyFallback(text, onDone) {
    try {
        const area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.style.position = 'fixed';
        area.style.opacity = '0';
        document.body.append(area);
        area.select();
        document.execCommand('copy');
        area.remove();
        onDone();
    } catch (_) {}
}

function detExtractAlertIocs(detail) {
    const list = [];
    const seen = new Set();
    const add = (type, value, source) => {
        const clean = String(value || '').trim();
        if (!clean || clean === '—') return;
        const key = `${type}:${clean.toLowerCase()}`;
        if (seen.has(key)) return;
        seen.add(key);
        list.push({ type, value: clean, source });
    };

    const payload = (detail && detail.payload) || {};
    const process = payload.process || {};
    const finding = (detail && detail.finding) || {};

    // 1. Hashes from detection & intel lookups
    if (detail && detail.file_hash) {
        add('SHA-256', detail.file_hash, process.name ? `process · ${process.name}` : 'alert file hash');
    }
    if (Array.isArray(finding.intel)) {
        finding.intel.forEach((item) => {
            if (item && item.sha256) add('SHA-256', item.sha256, item.role || 'intel lookup');
        });
    }

    // 2. Scan command line & NGSIEM telemetry for hashes, URLs, IPs, domains
    const scanText = (text, source) => {
        if (!text || typeof text !== 'string') return;
        const sha = text.match(/\b[0-9a-fA-F]{64}\b/g) || [];
        sha.forEach((h) => add('SHA-256', h.toLowerCase(), source));

        const urls = text.match(/\bhttps?:\/\/[^\s"'<>]+/gi) || [];
        urls.forEach((u) => add('URL', u.replace(/[),.;]+$/, ''), source));

        const ips = text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [];
        ips.forEach((ip) => {
            if (!DET_IOC_SKIP_IPS.has(ip)) add('IP', ip, source);
        });

        const domains = text.match(/\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,18}\b/g) || [];
        domains.forEach((dom) => {
            const lower = dom.toLowerCase();
            const tld = lower.split('.').pop();
            if (DET_IOC_SKIP_DOMAINS.has(tld)) return;
            if (payload.hostname && lower === String(payload.hostname).toLowerCase()) return;
            add('DOMAIN', lower, source);
        });
    };

    scanText(process.command_line, 'command line');
    if (finding.ngsiem && Array.isArray(finding.ngsiem.events)) {
        const netKeys = ['RemoteAddressIP4', 'RemoteIP', 'dst_ip', 'RemoteAddressIP6', 'DomainName', 'DnsRequest', 'RequestURL', 'url', 'domain', 'SHA256HashData', 'MD5HashData'];
        finding.ngsiem.events.forEach((ev) => {
            if (!ev || typeof ev !== 'object') return;
            netKeys.forEach((k) => {
                if (typeof ev[k] === 'string' && ev[k].trim()) {
                    const val = ev[k].trim();
                    if (/sha256/i.test(k)) add('SHA-256', val.toLowerCase(), `NGSIEM · ${k}`);
                    else if (/md5/i.test(k)) add('MD5', val.toLowerCase(), `NGSIEM · ${k}`);
                    else if (/ip/i.test(k) && !DET_IOC_SKIP_IPS.has(val)) add('IP', val, `NGSIEM · ${k}`);
                    else if (/url/i.test(k)) add('URL', val, `NGSIEM · ${k}`);
                    else if (/domain|dns/i.test(k)) add('DOMAIN', val.toLowerCase(), `NGSIEM · ${k}`);
                }
            });
        });
    }

    // 3. Endpoint, Device ID (aid), Process & User context
    if (payload.hostname) add('HOST', payload.hostname, 'alert payload');
    if (detail && detail.endpoint_id) add('AID', detail.endpoint_id, 'Falcon Device ID');
    if (process.name) add('PROCESS', process.name, 'alert process');
    if (payload.parent && payload.parent.name) add('PROCESS', payload.parent.name, 'parent');
    if (process.user) add('USER', process.user, 'process user');

    return list;
}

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
        this.checkFilter = 'all'; // all | unproven | counted
        this.answerOpen = false;
    }

    node(tag, className, text) {
        return this.page.node(tag, className, text);
    }

    /* Called on every refresh: the chosen tab, the scroll position and the focused tab stay as they were. */
    render(host, detail, { inline = false } = {}) {
        const selected = this.page.selectedId;
        let top = host.scrollTop;
        if (this.shownId !== selected) {
            this.shownId = selected;
            this.tab = 'checks';
            this.checkFilter = 'all';
            this.answerOpen = false;
            top = 0;
        }
        const focused = host.contains(document.activeElement) ? document.activeElement.dataset.detTab : null;
        host.replaceChildren();
        host.classList.toggle('has-selection', Boolean(selected));
        host.classList.toggle('is-inline', inline);
        if (!selected) return;
        if (!detail) {
            host.append(this.node('p', 'page-note det-loading-note', 'Loading…'));
            return;
        }
        if (detail.error) {
            host.append(this.node('p', 'page-status is-error', detail.error));
            return;
        }

        if (inline) {
            host.append(this.inlineBar(host, detail));
            if (detail.duplicate_of) {
                host.append(this.node('p', 'det-dup-banner', `This alert repeats ${detail.duplicate_of}. It is never triaged on its own.`));
            }
        } else {
            host.append(this.header(detail), this.tabs(host, detail, false));
        }

        const body = this.node('div', 'det-tab-body');
        body.setAttribute('role', 'tabpanel');
        if (this.tab === 'alert') this.alertTab(body, detail);
        else if (this.tab === 'ngsiem') this.ngsiemTab(body, detail);
        else if (this.tab === 'intel') this.intelTab(body, detail);
        else if (this.tab === 'trace') this.traceTab(body, detail);
        else this.checksTab(body, detail, host, inline);
        host.append(body);
        host.scrollTop = top;
        if (focused) {
            const button = host.querySelector(`[data-det-tab="${focused}"]`);
            if (button) button.focus({ preventScroll: true });
        }
    }

    /* Single compact row holding underline tabs on the left and actions on the right (inline mode). */
    inlineBar(host, detail) {
        const bar = this.node('div', 'det-inline-bar');
        const tabStrip = this.tabs(host, detail, true);
        const actions = this.node('div', 'det-inline-actions');

        const report = this.node('a', 'btn btn-primary btn-sm det-report', 'Create report');
        report.href = detReportUrl(detail.id);
        report.target = '_blank';
        report.rel = 'noopener';
        actions.append(report, this.investigateButton(detail));

        if (detail.finding) {
            actions.append(this.triageAgainButton(detail, 'Triage again'));
        }

        const close = this.node('button', 'det-inline-close', 'Close');
        close.type = 'button';
        close.addEventListener('click', () => this.page.closeDetail());
        actions.append(close);

        bar.append(tabStrip, actions);
        return bar;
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
        const actions = this.node('div', 'det-split-actions');
        const report = this.node('a', 'btn btn-primary btn-sm det-report', 'Create report');
        report.href = detReportUrl(detail.id);
        report.target = '_blank';
        report.rel = 'noopener';
        actions.append(report, this.investigateButton(detail));
        if (detail.finding) actions.append(this.triageAgainButton(detail, 'Triage again'));
        head.append(actions);
        if (detail.duplicate_of) {
            head.append(this.node('p', 'det-note', `This alert repeats ${detail.duplicate_of}. It is never triaged on its own.`));
        }
        return head;
    }

    investigateButton(detail) {
        const button = this.node('button', 'btn btn-secondary btn-sm det-investigate', 'Investigate');
        button.type = 'button';
        button.title = 'Open a new Session pre-filled with this alert context';
        button.addEventListener('click', async () => {
            if (!this.page.controller || typeof this.page.controller.investigateDetection !== 'function') return;
            button.disabled = true;
            try {
                await this.page.controller.investigateDetection(detail);
            } finally {
                button.disabled = false;
            }
        });
        return button;
    }

    tabCount(id, detail) {
        const finding = detail.finding;
        if (id === 'intel') {
            const iocCount = detExtractAlertIocs(detail).length;
            if (iocCount) return String(iocCount);
            if (finding && Array.isArray(finding.intel) && finding.intel.length) return String(finding.intel.length);
            if (finding && finding.cti && Array.isArray(finding.cti.iocs) && finding.cti.iocs.length) return String(finding.cti.iocs.length);
            return '';
        }
        if (!finding) return '';
        if (id === 'checks' && finding.checks_total) return `${finding.checks_answered || 0}/${finding.checks_total}`;
        if (id === 'ngsiem' && finding.ngsiem && finding.ngsiem.event_count != null) return String(finding.ngsiem.event_count);
        if (id === 'trace' && Array.isArray(finding.tool_trace) && finding.tool_trace.length) return String(finding.tool_trace.length);
        return '';
    }

    intelHitCount(finding) {
        if (!finding) return 0;
        let hits = 0;
        if (Array.isArray(finding.intel)) {
            finding.intel.forEach((item) => {
                if (!item || !Array.isArray(item.results)) return;
                item.results.forEach((r) => { if (r && r.status === 'found') hits += 1; });
            });
        }
        if (finding.cti) {
            if (Array.isArray(finding.cti.iocs)) {
                finding.cti.iocs.forEach((item) => { if (item && item.status === 'found') hits += 1; });
            }
            if (Array.isArray(finding.cti.watchlist_matches)) {
                hits += finding.cti.watchlist_matches.length;
            }
            if (Array.isArray(finding.cti.cves)) {
                finding.cti.cves.forEach((cve) => {
                    if (cve && (cve.cisa_kev || cve.in_techstack)) hits += 1;
                });
            }
        }
        return hits;
    }

    tabs(host, detail, inline = false) {
        const bar = this.node('div', 'det-tabs');
        bar.setAttribute('role', 'tablist');
        const hasIntelHit = this.intelHitCount(detail && detail.finding) > 0;
        DET_TABS.forEach(([id, label]) => {
            const count = this.tabCount(id, detail);
            const button = this.node('button', `det-tab${id === this.tab ? ' is-active' : ''}`);
            button.type = 'button';
            button.dataset.detTab = id;
            button.setAttribute('role', 'tab');
            button.setAttribute('aria-selected', id === this.tab ? 'true' : 'false');
            button.append(this.node('span', null, label));
            if (id === 'intel' && hasIntelHit) {
                const dot = this.node('span', 'det-tab-hit-dot');
                dot.setAttribute('aria-hidden', 'true');
                button.append(dot);
            }
            if (count) button.append(this.node('span', 'det-tab-count', count));
            button.addEventListener('click', () => {
                this.tab = id;
                if (!inline) host.scrollTop = 0;
                this.render(host, this.page.detail, { inline });
                const next = host.querySelector(`[data-det-tab="${id}"]`);
                if (next) next.focus({ preventScroll: true });
            });
            bar.append(button);
        });
        return bar;
    }

    // -- checks tab --------------------------------------------------------
    checksTab(host, detail, rootHost, inline) {
        const finding = detail.finding;
        if (!finding) {
            host.append(this.node('p', 'page-note', 'The agent has not triaged this alert yet.'));
            // A run that used up its attempts is not retried on its own.
            if ((detail.triage || {}).state === 'failed') host.append(this.triageAgainButton(detail, 'Retry triage'));
        } else if (finding.checks_total) {
            this.renderAssessment(host, detail, finding, rootHost, inline);
        } else {
            this.renderPlainFinding(host, detail, finding);
        }

        const history = detail.history || [];
        if (history.length) {
            const list = this.node('ul', 'det-history');
            history.forEach((old) => {
                list.append(this.node('li', null, `${DET_VERDICT_LABEL[old.verdict] || old.verdict}, ${detConfidence(old)} · ${detWhen(old.created_at)}`));
            });
            const card = this.node('div', 'det-panel');
            card.append(this.section('Earlier findings', list));
            host.append(card);
        }
    }

    /* Unified hairline container: verdict & summary on left, editorial recommendations on right. */
    verdictCard(finding) {
        const card = this.node('div', `det-verdict verdict-${finding.verdict}`);
        const row = this.node('div', 'det-verdict-row');
        const ring = this.node('div', 'det-ring');
        ring.style.setProperty('--ring', String(finding.percent || 0));
        ring.setAttribute('aria-hidden', 'true');
        ring.append(this.node('span', null, `${finding.percent || 0}%`));

        const words = this.node('div', 'det-verdict-words');
        const titleLine = this.node('div', 'det-verdict-title-line');
        titleLine.append(
            this.node('strong', 'det-verdict-name', DET_VERDICT_LABEL[finding.verdict] || finding.verdict),
            this.node('span', 'det-verdict-count', detConfidence(finding)),
        );
        const info = this.node('span', 'det-info-tip', 'info');
        info.title = DET_PERCENT_HELP;
        titleLine.append(info);
        words.append(titleLine);

        if (finding.summary) {
            words.append(this.node('p', 'det-text det-verdict-summary', finding.summary));
        }
        row.append(ring, words);
        card.append(row);

        if (finding.verdict_note) {
            card.append(this.node('p', 'det-warning', finding.verdict_note));
        }
        return card;
    }

    /* A finding with checks: unified verdict+recs hero, filterable evidence grid, then assessment. */
    renderAssessment(host, detail, finding, rootHost, inline) {
        const hero = this.node('div', 'det-hero-grid');
        hero.append(
            this.verdictCard(finding),
            this.recommendations('Rekomendasi', finding, DET_REC_LABEL_ID,
                'Belum ada rekomendasi.', 'Read-only · tidak dijalankan otomatis.'),
        );
        host.append(hero);

        // Filterable divided evidence checklist
        const ordered = detOrderChecks(finding.checks || []);
        const countedCount = ordered.filter((c) => c.status === 'counted').length;
        const unprovenCount = ordered.length - countedCount;
        const visibleChecks = this.checkFilter === 'unproven'
            ? ordered.filter((c) => c.status !== 'counted')
            : this.checkFilter === 'counted'
            ? ordered.filter((c) => c.status === 'counted')
            : ordered;

        const checksPanel = this.node('section', 'det-panel det-checks-panel');
        const checksHeader = this.node('div', 'det-panel-head');
        checksHeader.append(this.node('h4', null, `Cek (${countedCount}/${ordered.length})`));

        const filterBar = this.node('div', 'det-check-filters');
        [
            ['all', `Semua (${ordered.length})`],
            ['unproven', `Belum terbukti (${unprovenCount})`],
            ['counted', `Terbukti (${countedCount})`],
        ].forEach(([fid, flabel]) => {
            const btn = this.node('button', `det-check-filter-btn${this.checkFilter === fid ? ' is-active' : ''}`, flabel);
            btn.type = 'button';
            btn.addEventListener('click', () => {
                this.checkFilter = fid;
                if (rootHost) this.render(rootHost, this.page.detail, { inline });
            });
            filterBar.append(btn);
        });
        checksHeader.append(filterBar);
        checksPanel.append(checksHeader);

        if (!visibleChecks.length) {
            checksPanel.append(this.node('p', 'page-note det-panel-empty', 'Tidak ada cek pada filter ini.'));
        } else {
            const checks = this.node('ul', 'det-checks');
            visibleChecks.forEach((check) => {
                const [symbol, label] = DET_CHECK_STATE[check.status] || DET_CHECK_STATE.unknown;
                const item = this.node('li', `det-check is-${check.status}`);
                const head = this.node('div', 'det-check-head');
                head.append(this.node('span', 'det-check-mark', symbol), this.node('strong', 'det-mono', check.id));
                if (check.mandatory) head.append(this.node('span', 'det-check-must', '· wajib'));
                head.append(this.node('span', 'det-check-state', label));
                item.append(head, this.node('p', 'det-check-question', check.question));
                if (check.answer) item.append(this.node('p', 'det-text', check.answer));
                if (check.quote) item.append(this.node('code', 'det-quote', check.quote));
                checks.append(item);
            });
            checksPanel.append(checks);
        }
        host.append(checksPanel);

        // Extra findings if present
        if ((finding.extra_findings || []).length) {
            const extraPanel = this.node('section', 'det-panel det-checks-panel');
            const extraHead = this.node('div', 'det-panel-head');
            extraHead.append(this.node('h4', null, 'Temuan lain'));
            extraPanel.append(extraHead);
            const extra = this.node('ul', 'det-checks');
            finding.extra_findings.forEach((found) => {
                const item = this.node('li', `det-check is-${found.verified ? 'counted' : 'unverified'}`);
                item.append(this.node('p', 'det-text', found.finding));
                if (found.quote) item.append(this.node('code', 'det-quote', found.quote));
                if (!found.verified) item.append(this.node('span', 'det-check-state', 'kutipan tidak ditemukan'));
                extra.append(item);
            });
            extraPanel.append(extra);
            host.append(extraPanel);
        }

        // Clean hairline Assessment property grid + provenance footer
        const assessment = finding.assessment || {};
        const ruleFit = assessment.rule_fit || {};
        const ruleFitLabel = {
            matches: 'Sesuai dengan rule',
            mismatch: 'Tidak sesuai dengan rule',
            unclear: 'Belum cukup bukti',
        };
        const ruleText = ruleFitLabel[ruleFit.status] || ruleFit.status || '—';

        const assessPanel = this.node('section', 'det-panel det-assessment-panel');
        const assessHead = this.node('div', 'det-assess-head');
        assessHead.append(
            this.node('h4', null, 'Assessment'),
            this.node('span', 'det-rule-summary', `Kecocokan rule: ${ruleText}`),
        );
        assessPanel.append(assessHead);

        const grid = this.node('dl', 'det-assess-grid');
        const add = (label, value) => {
            const cell = this.node('div', 'det-assess-cell');
            cell.append(this.node('dt', null, label), this.node('dd', null, value || '—'));
            grid.append(cell);
        };
        add('Apa yang terjadi', assessment.what_happened);
        add('Dasar kecocokan rule', ruleFit.reason);
        add('Izin', assessment.authorization);
        add('Dampak', assessment.impact);
        add('Belum diketahui', (assessment.unknowns || []).join('; '));
        assessPanel.append(grid);

        const footer = this.node('div', 'det-provenance');
        footer.append(this.privacyChips(finding));
        if (finding.skill) {
            footer.append(this.node('span', 'det-run-inline det-mono', `Skill: ${finding.skill} (${finding.skill_hash || '—'})`));
        }
        assessPanel.append(footer);
        assessPanel.append(this.node('p', 'det-note det-percent-caption', DET_PERCENT_HELP));
        host.append(assessPanel);
    }

    /* A finding made before there were checks. */
    renderPlainFinding(host, detail, finding) {
        const panel = this.node('div', 'det-panel');
        panel.append(this.section('Summary', this.node('p', 'det-text', finding.summary)));

        const evidence = this.node('ul', 'det-list');
        (finding.evidence || []).forEach((item) => evidence.append(this.node('li', null, item)));
        panel.append(this.section('Evidence', (finding.evidence || []).length ? evidence : this.node('p', 'page-note', 'None given.')));

        panel.append(this.recommendations('Recommended next steps', finding, DET_REC_LABEL,
            'No recommendations.', 'Advice for an analyst. The agent is read-only and nothing here runs automatically.'));
        panel.append(this.privacyChips(finding));
        host.append(panel);
    }

    recommendations(title, finding, labels, empty, footnote) {
        const block = this.node('section', 'det-hero-recs');
        const head = this.node('div', 'det-recs-head');
        head.append(this.node('h4', null, title), this.node('span', 'det-recs-sub', footnote));
        block.append(head);

        const list = finding.recommendations || [];
        if (!list.length) {
            block.append(this.node('p', 'page-note', empty));
            return block;
        }
        const recs = this.node('ol', 'det-recs');
        list.forEach((rec, index) => {
            const row = this.node('li', 'det-rec');
            row.append(this.node('span', 'det-rec-num', `${index + 1}.`));
            const body = this.node('div', 'det-rec-body');
            body.append(
                this.node('span', `det-kind kind-${rec.kind}`, `${labels[rec.kind] || rec.kind}: `),
                this.node('span', 'det-text', rec.detail),
            );
            row.append(body);
            recs.append(row);
        });
        block.append(recs);
        return block;
    }

    // -- alert tab ---------------------------------------------------------
    alertTab(host, detail) {
        host.append(this.statuses(detail));
        const chain = this.processChain(detail.payload || {});
        const layout = this.node('div', chain ? 'det-alert-grid' : 'det-alert-single');

        if (chain) {
            const chainCard = this.node('section', 'det-panel det-chain-card');
            chainCard.append(this.section('Process chain', chain));
            layout.append(chainCard);
        }

        const factsCard = this.node('section', 'det-panel det-facts-card');
        factsCard.append(this.section('Alert', this.facts(detail, detail.payload || {})));
        const id = this.node('p', 'page-note det-id');
        id.append(document.createTextNode('Falcon composite ID '), this.node('code', null, detail.id));
        factsCard.append(id);
        layout.append(factsCard);

        host.append(layout);

        const finding = detail.finding;
        if (finding && Array.isArray(finding.decoded) && finding.decoded.length) {
            this.renderDecodedPayloads(host, finding.decoded);
        }
        if (finding && finding.fleet) {
            this.renderFleetContext(host, finding.fleet);
        }
    }

    renderDecodedPayloads(host, items) {
        const panel = this.node('section', 'det-panel det-checks-panel det-context-panel');
        const head = this.node('div', 'det-panel-head');
        const headLeft = this.node('div', 'det-panel-head-left');
        headLeft.append(
            this.node('h4', null, 'Decoded command payloads'),
            this.node('span', 'det-panel-sub', `${items.length} decoded`),
        );
        head.append(headLeft);
        panel.append(head);

        const list = this.node('ul', 'det-intel-list');
        items.forEach((item) => {
            if (!item || !item.decoded) return;
            const row = this.node('li', 'det-intel-item');
            const rh = this.node('div', 'det-intel-head');
            if (item.encoding) rh.append(this.node('span', 'det-ioc-kind', String(item.encoding)));
            rh.append(this.node('strong', 'det-intel-role', String(item.source || 'cmdline')));
            rh.append(this.copyButton(String(item.decoded), 'decoded payload', 'Copy'));
            row.append(rh);
            const pre = this.node('pre', 'det-decoded-pre', String(item.decoded));
            row.append(pre);
            list.append(row);
        });
        if (list.childElementCount) {
            panel.append(list);
            host.append(panel);
        }
    }

    renderFleetContext(host, fleet) {
        if (!fleet || typeof fleet !== 'object') return;
        const panel = this.node('section', 'det-panel det-checks-panel det-context-panel');
        const head = this.node('div', 'det-panel-head');
        const headLeft = this.node('div', 'det-panel-head-left');
        const days = fleet.window_days || 7;
        headLeft.append(
            this.node('h4', null, `Fleet prevalence (${days}d)`),
            this.node('span', 'det-panel-sub', 'Local cross-host blast radius'),
        );
        head.append(headLeft);
        panel.append(head);

        const body = this.node('div', 'det-fleet-body');
        const grid = this.node('div', 'det-fleet-grid');
        const addMetric = (label, value, sub, tone = '') => {
            const box = this.node('div', `det-fleet-box${tone ? ` ${tone}` : ''}`);
            box.append(
                this.node('span', 'det-fleet-label', label),
                this.node('strong', 'det-fleet-val', value),
            );
            if (sub) box.append(this.node('span', 'det-fleet-sub', sub));
            grid.append(box);
        };

        const scopeWords = (scope) => String(scope || '').replace(/_/g, ' ');
        if (fleet.same_hash) {
            const h = fleet.same_hash;
            const tone = h.unique_hosts >= 4 ? 'is-wide' : (h.unique_hosts >= 2 ? 'is-warn' : '');
            addMetric(
                'Same file hash',
                `${h.unique_hosts} host${h.unique_hosts === 1 ? '' : 's'}`,
                `${h.total_alerts} alert${h.total_alerts === 1 ? '' : 's'} · ${scopeWords(h.scope)}`,
                tone,
            );
        }
        if (fleet.same_rule) {
            const r = fleet.same_rule;
            addMetric(
                'Same detection rule',
                `${r.unique_hosts} host${r.unique_hosts === 1 ? '' : 's'}`,
                `${r.total_alerts} alert${r.total_alerts === 1 ? '' : 's'} · ${scopeWords(r.scope)}`,
            );
        }
        if (fleet.same_host_2h_alerts != null) {
            const n = Number(fleet.same_host_2h_alerts);
            addMetric(
                'Same host (±2h burst)',
                `${n} alert${n === 1 ? '' : 's'}`,
                n >= 3 ? 'Multiple alerts in short window' : 'Low host burst',
                n >= 4 ? 'is-warn' : '',
            );
        }
        body.append(grid);

        const otherHosts = [];
        const seen = new Set();
        [fleet.same_hash && fleet.same_hash.other_hosts, fleet.same_rule && fleet.same_rule.other_hosts].forEach((arr) => {
            (Array.isArray(arr) ? arr : []).forEach((h) => {
                if (h && !seen.has(h)) {
                    seen.add(h);
                    otherHosts.push(h);
                }
            });
        });
        if (otherHosts.length) {
            const chips = this.node('div', 'det-cti-meta');
            chips.append(this.node('span', 'det-panel-sub', 'Other affected hosts:'));
            otherHosts.forEach((h) => chips.append(this.node('span', 'det-cti-chip is-mono', String(h))));
            body.append(chips);
        }

        panel.append(body);
        host.append(panel);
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

    /* Three separate cells in a unified hairline strip, because Falcon, Triage and Agent can disagree. */
    statuses(detail) {
        const list = this.node('ul', 'det-statuses');
        const line = (name, text, note, bad) => {
            const item = this.node('li');
            item.append(this.node('span', 'det-status-name', name));
            item.append(this.node('span', bad ? 'det-status-val is-bad' : 'det-status-val', text));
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
        const add = (label, value, { mono = false, wide = false, code = false } = {}) => {
            const cell = this.node('div', wide ? 'det-fact-cell is-wide' : 'det-fact-cell');
            cell.append(this.node('dt', null, label));
            const dd = this.node('dd', code ? 'det-cmd' : mono ? 'det-mono' : null, value || '—');
            cell.append(dd);
            grid.append(cell);
        };
        add('Severity', detail.severity);
        add('Host', payload.hostname || detail.endpoint_id, { mono: true });
        // The device ID (aid) is what an analyst searches the host's events with in Falcon.
        add('Device ID (aid)', detail.endpoint_id, { mono: true });
        add('User', process.user);
        add('Process', process.name, { mono: true });
        add('First seen', detWhen(detail.first_seen_at));
        add('Command line', process.command_line, { wide: true, code: Boolean(process.command_line) });
        add('File hash', detail.file_hash, { mono: true, wide: true });
        return grid;
    }

    // -- intel & IOC tab ---------------------------------------------------
    copyButton(value, label, text = 'Copy') {
        const btn = this.node('button', 'det-copy-btn', text);
        btn.type = 'button';
        btn.addEventListener('click', (event) => {
            event.stopPropagation();
            detCopyToClipboard(value, btn, label);
        });
        return btn;
    }

    renderIocSection(host, detail) {
        const iocs = detExtractAlertIocs(detail);
        const panel = this.node('section', 'det-panel det-checks-panel');
        const head = this.node('div', 'det-panel-head');
        head.append(this.node('h4', null, `IOCs in this alert (${iocs.length})`));
        if (iocs.length) {
            const allText = iocs.map((item) => `${item.type}: ${item.value}`).join('\n');
            head.append(this.copyButton(allText, `${iocs.length} IOCs`, 'Copy all IOCs'));
        }
        panel.append(head);

        if (!iocs.length) {
            panel.append(this.node('p', 'page-note det-panel-empty', 'No IOCs extracted from this alert.'));
            host.append(panel);
            return;
        }

        const list = this.node('ul', 'det-ioc-list');
        iocs.forEach((ioc) => {
            const row = this.node('li', 'det-ioc-row');
            row.append(
                this.node('span', 'det-ioc-type det-mono', ioc.type),
                this.node('code', 'det-ioc-value det-mono', ioc.value),
                this.node('span', 'det-ioc-source', ioc.source),
                this.copyButton(ioc.value, ioc.type, 'Copy'),
            );
            list.append(row);
        });
        panel.append(list);
        host.append(panel);
    }

    intelStatusMeta(status, data) {
        if (status === 'clean' && data && data.state === 'allowlisted') {
            return { cls: 'is-allowlisted', label: 'Allowlisted' };
        }
        if (status === 'found') return { cls: 'is-found', label: 'Found' };
        if (status === 'clean') return { cls: 'is-clean', label: 'Clean' };
        if (status === 'error') return { cls: 'is-error', label: 'Error' };
        if (status === 'skipped') return { cls: 'is-skipped', label: 'Skipped' };
        return { cls: 'is-not-found', label: 'Not found' };
    }

    renderVareonMetadata(container, data) {
        if (!data || typeof data !== 'object') return;
        const chips = this.node('div', 'det-cti-meta');
        if (data.confidence_score != null) {
            const confLabel = data.actionability_label
                ? `conf ${data.confidence_score} · ${data.actionability_label}`
                : `conf ${data.confidence_score}`;
            chips.append(this.node('span', 'det-intel-pill is-accent', confLabel));
        }
        if (data.recommended_action) {
            chips.append(this.node('span', 'det-cti-chip', `action: ${data.recommended_action}`));
        }
        if (data.seen_count) {
            chips.append(this.node('span', 'det-cti-chip is-mono', `seen ${data.seen_count}x`));
        }
        if (data.tlp) {
            chips.append(this.node('span', 'det-cti-chip is-mono', `TLP:${String(data.tlp).toUpperCase()}`));
        }
        if (data.first_seen || data.last_seen) {
            const span = [data.first_seen, data.last_seen].filter(Boolean).join(' → ');
            chips.append(this.node('span', 'det-cti-chip is-mono', span));
        }
        (Array.isArray(data.threat_actors) ? data.threat_actors : []).forEach((ta) => {
            if (ta) chips.append(this.node('span', 'det-cti-chip is-ta', `TA: ${ta}`));
        });
        (Array.isArray(data.tags) ? data.tags : []).forEach((tag) => {
            if (tag) chips.append(this.node('span', 'det-cti-chip', `#${tag}`));
        });
        (Array.isArray(data.providers) ? data.providers : []).forEach((p) => {
            if (!p || !p.name) return;
            const score = p.score != null ? ` (${p.score})` : '';
            const isBad = p.verdict === 'malicious' || p.verdict === 'suspicious';
            chips.append(this.node('span', `det-cti-chip${isBad ? ' is-provider-bad' : ''}`, `${p.name}: ${p.verdict || 'unknown'}${score}`));
        });
        if (chips.childElementCount) container.append(chips);

        const sources = Array.isArray(data.sources) ? data.sources : [];
        if (sources.length) {
            const box = this.node('div', 'det-cti-articles');
            box.append(this.node('div', 'det-cti-articles-label', 'CTI articles & reports'));
            sources.forEach((s) => {
                if (!s || typeof s !== 'object') return;
                const row = this.node('div', 'det-cti-article-row');
                const title = String(s.source_name || 'CTI report');
                if (typeof s.url === 'string' && /^https?:\/\//i.test(s.url)) {
                    const link = this.node('a', 'det-cti-article-link', `${title} ↗`);
                    link.href = s.url;
                    link.target = '_blank';
                    link.rel = 'noopener noreferrer';
                    row.append(link);
                } else {
                    row.append(this.node('strong', null, title));
                }
                if (s.context) row.append(this.node('span', 'det-cti-article-ctx', String(s.context)));
                box.append(row);
            });
            if (box.childElementCount > 1) container.append(box);
        }
    }

    renderIntelSummaryStrip(host, finding) {
        const hashItems = Array.isArray(finding.intel) ? finding.intel : [];
        const cti = finding.cti;
        const ctiIocs = (cti && Array.isArray(cti.iocs)) ? cti.iocs : [];
        const entities = (cti && Array.isArray(cti.entities)) ? cti.entities : [];
        const articles = (cti && Array.isArray(cti.articles)) ? cti.articles : [];
        const cves = (cti && Array.isArray(cti.cves)) ? cti.cves : [];
        const watchlist = (cti && Array.isArray(cti.watchlist_matches)) ? cti.watchlist_matches : [];
        if (!hashItems.length && !cti) return;

        if (watchlist.length) {
            const banner = this.node('div', 'det-watchlist-banner');
            const left = this.node('div', 'det-watchlist-left');
            left.append(this.node('span', 'det-watchlist-label', 'Watchlist match'));
            watchlist.forEach((ta) => {
                if (ta) left.append(this.node('span', 'det-cti-chip is-ta', `TA: ${ta}`));
            });
            banner.append(left, this.node('span', 'det-watchlist-note', 'Tracked on your Vareon client watchlist'));
            host.append(banner);
        }

        let hashHits = 0;
        let allowlisted = 0;
        hashItems.forEach((item) => {
            if (!item || !Array.isArray(item.results)) return;
            item.results.forEach((r) => {
                if (!r) return;
                if (r.status === 'found') hashHits += 1;
                if (r.status === 'clean' && r.data && r.data.state === 'allowlisted') allowlisted += 1;
            });
        });
        let ctiHits = 0;
        let notFound = 0;
        ctiIocs.forEach((item) => {
            if (!item) return;
            if (item.status === 'found') ctiHits += 1;
            else if (item.status === 'clean' && item.data && item.data.state === 'allowlisted') allowlisted += 1;
            else if (item.status === 'not_found') notFound += 1;
        });
        const totalHits = hashHits + ctiHits;
        const d3fendCount = (cti && cti.technique && Array.isArray(cti.technique.countermeasures))
            ? cti.technique.countermeasures.length
            : 0;
        const kevCount = cves.filter((c) => c && c.cisa_kev).length;
        const techstackCount = cves.filter((c) => c && c.in_techstack).length;

        const strip = this.node('div', 'det-cti-summary');
        const metrics = this.node('div', 'det-cti-summary-metrics');
        if (totalHits > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-found', `${totalHits} intel hit${totalHits === 1 ? '' : 's'}`));
        } else {
            metrics.append(this.node('span', 'det-intel-pill is-not-found', '0 malicious hits'));
        }
        if (allowlisted > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-allowlisted', `${allowlisted} allowlisted in Vareon`));
        }
        if (cves.length > 0) {
            const cveLabel = kevCount > 0 ? `${cves.length} CVE (${kevCount} KEV)` : `${cves.length} CVE${cves.length === 1 ? '' : 's'}`;
            metrics.append(this.node('span', `det-intel-pill ${kevCount > 0 ? 'is-found' : 'is-accent'}`, cveLabel));
        }
        if (techstackCount > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-accent', 'In client techstack'));
        }
        if (entities.length > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-accent', `${entities.length} Vareon ${entities.length === 1 ? 'entity' : 'entities'}`));
        }
        if (articles.length > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-info', `${articles.length} related article${articles.length === 1 ? '' : 's'}`));
        }
        if (watchlist.length > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-found', `${watchlist.length} watchlist TA${watchlist.length === 1 ? '' : 's'}`));
        }
        if (notFound > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-not-found', `${notFound} not listed`));
        }
        if (d3fendCount > 0) {
            metrics.append(this.node('span', 'det-intel-pill is-accent', `${d3fendCount} D3FEND countermeasures`));
        }
        if (cti && cti.error) {
            metrics.append(this.node('span', 'det-intel-pill is-error', 'Vareon unreachable'));
        }
        strip.append(metrics, this.node('span', 'det-cti-summary-note', 'Read-only enrichment · Private IPs & local hosts excluded'));
        host.append(strip);
    }

    renderVareonContextual(host, cti) {
        if (!cti || cti.error) return;
        const cves = Array.isArray(cti.cves) ? cti.cves : [];
        const entities = Array.isArray(cti.entities) ? cti.entities : [];
        const articles = Array.isArray(cti.articles) ? cti.articles : [];
        const queries = Array.isArray(cti.artifact_queries) ? cti.artifact_queries : [];
        const unmatched = queries
            .filter((q) => q && !q.matched && q.term)
            .map((q) => String(q.term));
        if (!cves.length && !entities.length && !articles.length && !unmatched.length) return;

        const panel = this.node('section', 'det-panel det-checks-panel');
        const head = this.node('div', 'det-panel-head');
        const headLeft = this.node('div', 'det-panel-head-left');
        headLeft.append(
            this.node('h4', null, 'Vareon Contextual Intelligence'),
            this.node('span', 'det-panel-sub', 'Entities, CVE exposure & related CTI articles'),
        );
        head.append(headLeft);
        panel.append(head);

        if (cves.length) {
            const sec = this.node('div', 'det-ctx-section');
            sec.append(this.node('div', 'det-ctx-heading', 'CVE Exposure & PIR Cross-Reference'));
            cves.forEach((cve) => {
                if (!cve || !cve.cve_id) return;
                const priority = Boolean(cve.cisa_kev || cve.in_techstack);
                const card = this.node('div', `det-ctx-card${priority ? ' is-priority' : ''}`);
                const ch = this.node('div', 'det-ctx-card-head');
                ch.append(this.node('span', 'det-ctx-card-title is-mono', String(cve.cve_id)));
                if (cve.cvss_score != null) {
                    const sevLabel = cve.severity ? `CVSS ${cve.cvss_score} ${cve.severity}` : `CVSS ${cve.cvss_score}`;
                    ch.append(this.node('span', 'det-intel-pill is-found', sevLabel));
                }
                if (cve.cisa_kev) ch.append(this.node('span', 'det-intel-pill is-found', 'CISA KEV'));
                if (cve.in_techstack) ch.append(this.node('span', 'det-intel-pill is-accent', 'In client techstack'));
                if (cve.epss_score != null) ch.append(this.node('span', 'det-cti-chip is-mono', `EPSS ${cve.epss_score}`));
                if (cve.role) ch.append(this.node('span', 'det-panel-sub', `from ${cve.role}`));
                card.append(ch);
                if (cve.summary) card.append(this.node('p', 'det-ctx-desc', String(cve.summary)));
                const meta = this.node('div', 'det-cti-meta');
                (Array.isArray(cve.pirs) ? cve.pirs : []).forEach((p) => {
                    if (p) meta.append(this.node('span', 'det-intel-pill is-info', `PIR: ${p}`));
                });
                (Array.isArray(cve.threat_actors) ? cve.threat_actors : []).forEach((ta) => {
                    if (ta) meta.append(this.node('span', 'det-cti-chip is-ta', `TA: ${ta}`));
                });
                (Array.isArray(cve.affected_products) ? cve.affected_products : []).forEach((pr) => {
                    if (pr) meta.append(this.node('span', 'det-cti-chip', String(pr)));
                });
                if (meta.childElementCount) card.append(meta);
                sec.append(card);
            });
            panel.append(sec);
        }

        if (entities.length) {
            const sec = this.node('div', 'det-ctx-section');
            sec.append(this.node('div', 'det-ctx-heading', 'Matched Vareon Entities'));
            entities.forEach((ent) => {
                if (!ent || !ent.name) return;
                const card = this.node('div', 'det-ctx-card');
                const ch = this.node('div', 'det-ctx-card-head');
                ch.append(
                    this.node('span', 'det-ioc-kind', String(ent.type || 'entity')),
                    this.node('span', 'det-ctx-card-title', String(ent.name)),
                );
                if (ent.query) {
                    const matchSub = ent.role ? `matched "${ent.query}" (${ent.role})` : `matched "${ent.query}"`;
                    ch.append(this.node('span', 'det-panel-sub', matchSub));
                }
                if (ent.watched) ch.append(this.node('span', 'det-intel-pill is-found', 'Watchlist'));
                if (ent.mentions_30d != null) ch.append(this.node('span', 'det-cti-chip is-mono', `${ent.mentions_30d} mentions (30d)`));
                if (ent.last_seen) ch.append(this.node('span', 'det-cti-chip is-mono', `last seen ${ent.last_seen}`));
                card.append(ch);
                if (ent.description) card.append(this.node('p', 'det-ctx-desc', String(ent.description)));
                if (Array.isArray(ent.aliases) && ent.aliases.length) {
                    const meta = this.node('div', 'det-cti-meta');
                    ent.aliases.forEach((al) => {
                        if (al) meta.append(this.node('span', 'det-cti-chip', `alias: ${al}`));
                    });
                    if (meta.childElementCount) card.append(meta);
                }
                sec.append(card);
            });
            panel.append(sec);
        }

        if (articles.length) {
            const sec = this.node('div', 'det-ctx-section');
            sec.append(this.node('div', 'det-ctx-heading', `Related CTI Articles (${articles.length})`));
            const list = this.node('ul', 'det-article-list');
            articles.forEach((art) => {
                if (!art || !art.title) return;
                const li = this.node('li', 'det-article-card');
                const top = this.node('div', 'det-article-top');
                const titleText = String(art.title);
                if (typeof art.url === 'string' && /^https?:\/\//i.test(art.url)) {
                    const link = this.node('a', 'det-article-link', `${titleText} ↗`);
                    link.href = art.url;
                    link.target = '_blank';
                    link.rel = 'noopener noreferrer';
                    top.append(link);
                } else {
                    top.append(this.node('strong', 'det-ctx-card-title', titleText));
                }
                const metaText = [art.source, art.posted_on, art.reliability_grade].filter(Boolean).join(' · ');
                if (metaText) top.append(this.node('span', 'det-article-meta', metaText));
                li.append(top);
                if (art.summary) li.append(this.node('p', 'det-article-summary', String(art.summary)));
                const chips = this.node('div', 'det-cti-meta');
                (Array.isArray(art.threat_actors) ? art.threat_actors : []).forEach((ta) => {
                    if (ta) chips.append(this.node('span', 'det-cti-chip is-ta', `TA: ${ta}`));
                });
                (Array.isArray(art.ttps) ? art.ttps : []).forEach((ttp) => {
                    if (ttp) chips.append(this.node('span', 'det-cti-chip is-mono', String(ttp)));
                });
                (Array.isArray(art.cves) ? art.cves : []).forEach((cid) => {
                    if (cid) chips.append(this.node('span', 'det-cti-chip is-mono', String(cid)));
                });
                if (chips.childElementCount) li.append(chips);
                list.append(li);
            });
            sec.append(list);
            panel.append(sec);
        }

        if (unmatched.length) {
            panel.append(this.node(
                'div',
                'det-ctx-unmatched',
                `Checked Vareon knowledge base (0 entity/article matches): ${unmatched.join(', ')}`,
            ));
        }

        panel.append(this.node(
            'p',
            'page-note det-panel-foot',
            'Contextual threat landscape only — entities and articles explain tools or CVEs globally and never prove execution or authorization on this host.',
        ));
        host.append(panel);
    }

    intelTab(host, detail) {
        const finding = detail.finding || {};
        this.renderIntelSummaryStrip(host, finding);
        if (finding.cti) {
            this.renderVareonContextual(host, finding.cti);
            const hasIocsOrTech = Boolean(
                finding.cti.error
                || (Array.isArray(finding.cti.iocs) && finding.cti.iocs.length)
                || (finding.cti.technique && Array.isArray(finding.cti.technique.countermeasures) && finding.cti.technique.countermeasures.length),
            );
            const hasContextual = Boolean(
                (Array.isArray(finding.cti.entities) && finding.cti.entities.length)
                || (Array.isArray(finding.cti.articles) && finding.cti.articles.length)
                || (Array.isArray(finding.cti.cves) && finding.cti.cves.length)
                || (Array.isArray(finding.cti.artifact_queries) && finding.cti.artifact_queries.length),
            );
            if (hasIocsOrTech || !hasContextual) {
                this.renderVareonCti(host, finding.cti);
            }
        }
        const items = finding.intel;
        const panel = this.node('section', 'det-panel det-checks-panel');
        const head = this.node('div', 'det-panel-head');
        const headLeft = this.node('div', 'det-panel-head-left');
        headLeft.append(this.node('h4', null, 'Intel hash'));
        if (Array.isArray(items) && items.length) {
            headLeft.append(this.node('span', 'det-panel-sub', `${items.length} SHA-256 checked`));
        }
        head.append(headLeft);
        panel.append(head);
        if (!Array.isArray(items) || !items.length) {
            panel.append(this.node('p', 'page-note det-panel-empty', 'No hash lookups are stored for this alert.'));
        } else {
            this.renderIntel(panel, finding);
            panel.append(this.node('p', 'page-note det-panel-foot', '"Not found" or "clean" never counts as proof that a file is allowed.'));
        }
        host.append(panel);
        this.renderIocSection(host, detail);
    }

    /* Multi-IOC and D3FEND enrichment from Vareon Intelligence. Strictly textContent. */
    renderVareonCti(host, cti) {
        const panel = this.node('section', 'det-panel det-checks-panel');
        const head = this.node('div', 'det-panel-head');
        const headLeft = this.node('div', 'det-panel-head-left');
        const iocs = Array.isArray(cti.iocs) ? cti.iocs : [];
        headLeft.append(this.node('h4', null, 'Vareon CTI (multi-IOC & D3FEND)'));
        headLeft.append(this.node(
            'span',
            'det-panel-sub',
            cti.error ? 'Degraded' : `${iocs.length} external IOC${iocs.length === 1 ? '' : 's'} checked`,
        ));
        head.append(headLeft);
        panel.append(head);

        if (cti.error) {
            panel.append(this.node('div', 'det-cti-error', `Vareon CTI tidak tersedia (${cti.error})`));
            host.append(panel);
            return;
        }

        const notable = iocs.filter((item) => item && item.status !== 'not_found');
        const notFound = iocs.filter((item) => item && item.status === 'not_found');

        if (notable.length) {
            const list = this.node('ul', 'det-intel-list');
            notable.forEach((item) => {
                const st = this.intelStatusMeta(item.status, item.data);
                const row = this.node('li', `det-intel-item${item.status === 'found' ? ' is-hit' : ''}`);
                const rowHead = this.node('div', 'det-intel-head');
                const kind = String(item.ioc_type || 'ioc').toUpperCase();
                const val = String(item.value || '');
                rowHead.append(
                    this.node('span', `det-intel-pill ${st.cls}`, st.label),
                    this.node('span', 'det-ioc-kind', kind),
                    this.node('strong', 'det-intel-role', item.role || 'context'),
                    this.node('code', 'det-quote det-intel-hash', val || '—'),
                );
                if (val) rowHead.append(this.copyButton(val, kind, 'Copy'));
                row.append(rowHead);

                const data = item.data || {};
                if (item.status === 'clean' && data.state === 'allowlisted') {
                    const reason = data.suppression_reason || 'allowlisted';
                    row.append(this.node(
                        'p',
                        'det-text det-intel-res is-muted',
                        `Listed on Vareon infrastructure allowlist (${reason}). Still verify host authorization.`,
                    ));
                } else if (item.summary) {
                    row.append(this.node('p', 'det-text det-intel-res', String(item.summary)));
                }
                this.renderVareonMetadata(row, data);
                list.append(row);
            });
            panel.append(list);
        } else if (!notFound.length) {
            panel.append(this.node('p', 'page-note det-panel-empty', 'No additional external IOCs were checked in Vareon.'));
        }

        if (notFound.length) {
            const details = document.createElement('details');
            details.className = 'det-cti-notfound';
            const summary = document.createElement('summary');
            summary.append(
                this.node('span', null, `Not found in Vareon (${notFound.length}) — click to inspect`),
                this.node('span', 'det-cti-notfound-preview', notFound.map((x) => x.value || '').filter(Boolean).join(' · ')),
            );
            details.append(summary);
            const ul = this.node('ul', 'det-cti-notfound-list');
            notFound.forEach((item) => {
                const li = this.node('li', 'det-cti-notfound-row');
                const kind = String(item.ioc_type || 'ioc').toUpperCase();
                const val = String(item.value || '');
                li.append(
                    this.node('span', 'det-ioc-kind', kind),
                    this.node('code', 'det-quote', val || '—'),
                    this.node('span', 'det-ioc-source', item.role || 'context'),
                );
                if (val) li.append(this.copyButton(val, kind, 'Copy'));
                ul.append(li);
            });
            details.append(ul);
            panel.append(details);
        }

        const tech = cti.technique;
        if (tech && Array.isArray(tech.countermeasures) && tech.countermeasures.length) {
            const box = this.node('div', 'det-d3fend-box');
            const dHead = this.node('div', 'det-d3fend-head');
            dHead.append(this.node('strong', null, 'MITRE D3FEND Countermeasures'));
            const techLabel = [tech.technique_id, tech.name].filter(Boolean).join(' · ');
            if (techLabel) dHead.append(this.node('span', 'det-intel-pill is-accent', techLabel));
            if (tech.tactic) dHead.append(this.node('span', 'det-panel-sub', String(tech.tactic)));
            const dChips = this.node('div', 'det-d3fend-chips');
            tech.countermeasures.forEach((c) => {
                if (!c || (!c.id && !c.name)) return;
                const chip = this.node('span', 'det-d3fend-chip');
                if (c.id) chip.append(this.node('code', null, String(c.id)));
                if (c.name) chip.append(document.createTextNode(String(c.name)));
                dChips.append(chip);
            });
            if (dChips.childElementCount) {
                box.append(dHead, dChips);
                panel.append(box);
            }
        }
        host.append(panel);
    }

    // -- NGSIEM tab --------------------------------------------------------
    ngsiemTab(host, detail) {
        const finding = detail.finding || {};
        const search = finding.ngsiem;
        const panel = this.node('div', 'det-panel det-ngsiem-panel');
        if (!search) {
            panel.append(this.node('p', 'page-note', 'No NGSIEM search record is stored for this alert.'));
            host.append(panel);
            return;
        }

        const metaStrip = this.node('div', 'det-meta-strip');
        metaStrip.append(this.node('span', null, `Search status: ${search.status || 'unknown'}`));
        if (search.repository) metaStrip.append(this.node('span', 'det-mono', `NGSIEM repository: ${search.repository}`));
        if (search.event_count != null) metaStrip.append(this.node('span', 'det-mono', `Events matched: ${search.event_count}`));
        if (search.start || search.end) metaStrip.append(this.node('span', null, `Time range: ${search.start || '—'} to ${search.end || '—'}`));
        panel.append(metaStrip);

        if (search.query_fallback) {
            const fallbackNote = search.query_fallback_status === 'complete'
                ? 'The filtered query returned no events; NGSIEM was retried with endpoint-only scope.'
                : 'The filtered query returned no events; an endpoint-only retry was attempted.';
            panel.append(this.node('p', 'page-note', fallbackNote));
        } else if (search.query_source === 'llm' && search.query) {
            panel.append(this.node('p', 'page-note', 'CQL proposed by the triage LLM and validated by the backend.'));
        }
        if (search.error) panel.append(this.node('p', 'page-status is-error', search.error));
        if (search.reason) panel.append(this.node('p', 'page-note', search.reason));
        if (search.query) {
            const query = document.createElement('details');
            query.className = 'det-answer';
            query.open = true;
            const summary = this.node('summary', null, 'CQL query');
            const code = document.createElement('pre');
            code.textContent = String(search.query);
            query.append(summary, code);
            panel.append(query);
        }
        if (search.costs && Object.keys(search.costs).length) {
            panel.append(this.node('p', 'page-note', `Query costs: ${JSON.stringify(search.costs)}`));
        }
        if (Array.isArray(search.warnings) && search.warnings.length) {
            panel.append(this.node('p', 'page-note', `Warnings: ${search.warnings.map(String).join('; ')}`));
        }

        const events = Array.isArray(search.events) ? search.events : [];
        if (!events.length) {
            panel.append(this.node('p', 'page-note', 'No matching telemetry events were returned.'));
            host.append(panel);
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
        panel.append(this.section('Telemetry events', list));
        if (search.events_truncated) {
            panel.append(this.node('p', 'page-note det-footnote', 'Only a bounded subset of matching events is stored.'));
        }
        host.append(panel);
    }

    /* What the intel sources said about the file hashes, as the model was shown it. Text only. */
    renderIntel(host, finding) {
        const list = this.node('ul', 'det-intel-list');
        finding.intel.forEach((item) => {
            const results = Array.isArray(item.results) ? item.results : [];
            const hasHit = results.some((r) => r && r.status === 'found');
            const row = this.node('li', `det-intel-item${hasHit ? ' is-hit' : ''}`);
            if (item.error) {
                row.append(this.node('p', 'det-text', 'Intel tidak tersedia'));
                list.append(row);
                return;
            }
            const head = this.node('div', 'det-intel-head');
            const fullHash = String(item.sha256 || '');
            head.append(
                this.node('strong', 'det-intel-role', item.role || 'hash'),
                this.node('code', 'det-quote det-intel-hash', fullHash || '—'),
            );
            if (fullHash) head.append(this.copyButton(fullHash, 'SHA-256', 'Copy'));
            row.append(head);

            const sourcesWrap = this.node('div', 'det-hash-sources');
            results.forEach((result) => {
                if (!result) return;
                const st = this.intelStatusMeta(result.status, result.data);
                const sr = this.node('div', 'det-hash-source-row');
                const muted = result.status === 'not_found' || result.status === 'skipped';
                sr.append(
                    this.node('span', 'det-hash-source-name', result.source || 'Source'),
                    this.node('span', `det-intel-pill ${st.cls}`, st.label),
                    this.node('span', `det-hash-source-summary${muted ? ' is-muted' : ''}`, result.summary || ''),
                );
                sourcesWrap.append(sr);
                if (result.source === 'Vareon' && result.status === 'found' && result.data) {
                    this.renderVareonMetadata(sourcesWrap, result.data);
                }
            });
            row.append(sourcesWrap);
            list.append(row);
        });
        host.append(list);
    }

    // -- trace tab ---------------------------------------------------------
    traceTab(host, detail) {
        const finding = detail.finding;
        const panel = this.node('div', 'det-panel');
        if (!finding) {
            panel.append(this.node('p', 'page-note', 'The agent has not triaged this alert yet.'));
            host.append(panel);
            return;
        }
        this.renderRun(panel, finding);
        panel.append(this.privacyChips(finding));
        host.append(panel);
    }

    /* What the agent called, which model answered, and its full answer. */
    renderRun(host, finding) {
        const usage = finding.usage || {};
        const tokens = usage.total_tokens != null ? `${usage.total_tokens} tokens` : null;
        const run = [finding.model, finding.provider && `via ${finding.provider}`, finding.duration_seconds != null && `${finding.duration_seconds}s`, tokens].filter(Boolean).join(' · ');
        host.append(this.node('p', 'det-meta-strip det-run', run || 'No run details.'));

        const calls = this.node('ol', 'det-list det-calls');
        (finding.tool_trace || []).forEach((call) => {
            const item = this.node('li');
            item.append(this.node('code', null, call.name || 'tool'));
            if (call.arguments) item.append(this.node('span', 'det-args', ` ${call.arguments}`));
            calls.append(item);
        });
        host.append(this.section('What the agent looked at', (finding.tool_trace || []).length ? calls : this.node('p', 'page-note', 'No tool calls recorded.')));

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
