// AI Controller Main Application
// Orchestrates all components

/* Sections reached through the Settings entry: they share one tab bar. */
const SETTINGS_SECTIONS = ['settings', 'mcp', 'operators', 'audit', 'reports'];
const SIDEBAR_COLLAPSE_KEY = 'samigpt.sidebar.collapsed';
const SECTION_LABELS = {
    home: 'Home',
    detection: 'Detection',
    triage: 'Triage',
    laporan: 'Alert Reports',
    sessions: 'Sessions',
    agent: 'Agent',
    cost: 'Cost',
    settings: 'Settings',
    mcp: 'MCP Server',
    operators: 'Operators',
    audit: 'Audit',
    reports: 'Reports',
};
const QUICK_JUMP_PAGES = [
    { label: 'Home', hint: 'Overview', section: 'home' },
    { label: 'Detection', hint: 'Falcon alerts', section: 'detection' },
    { label: 'Triage', hint: 'Poller & worker', section: 'triage' },
    { label: 'Alert Reports', hint: 'Saved drafts', section: 'laporan' },
    { label: 'Sessions', hint: 'SOC chat', section: 'sessions' },
    { label: 'Agent', hint: 'Skills & soul.md', section: 'agent' },
    { label: 'Cost', hint: 'LLM usage', section: 'cost' },
    { label: 'Settings · AI Provider', hint: 'Settings', section: 'settings', settingsPage: 'llm' },
    { label: 'Settings · MCP Server', hint: 'Settings', section: 'mcp' },
    { label: 'Settings · Integrations', hint: 'Settings', section: 'settings', settingsPage: 'integrations' },
    { label: 'Settings · Appearance', hint: 'Settings', section: 'settings', settingsPage: 'appearance' },
    { label: 'Settings · Operators', hint: 'Settings', section: 'operators' },
    { label: 'Settings · Audit', hint: 'Settings', section: 'audit' },
    { label: 'Settings · Reports', hint: 'Settings', section: 'reports' },
];

class AIController {
    constructor() {
        // Core state
        this.activeSessionId = null;
        this.uiDebugMode = false;
        this.uiThinkingMode = false;
        this.generalDefaults = {
            max_tool_iterations: 12,
            tool_result_chars: 8000,
            trace_chars: 6000,
            request_timeout_seconds: 180,
        };
        this.activeSection = 'home';
        this.activeSettingsPage = 'llm';
        this.mcpReadiness = null;
        this.lastMCPAlertCode = null;
        
        // Initialize managers
        this.api = new APIClient();
        this.wsManager = new WebSocketManager(this);
        this.terminal = new TerminalRenderer(this);
        this.sessionManager = new SessionManager(this);
        this.modals = new ModalManager(this);
        this.settingsManager = new SettingsManager(this);
        this.integrationsSettings = new IntegrationsSettingsManager(this);
        this.mcpPanel = new MCPPanel(this);
        this.costManager = new CostManager(this);
        this.reportsManager = new ReportsManager(this);
        this.auditManager = new AuditManager(this);
        this.homeManager = new HomeManager(this);
        this.triageManager = new TriageManager(this);
        this.detectionsManager = new DetectionsManager(this);
        this.laporanManager = new LaporanManager(this);
        this.agentManager = new AgentManager(this);
        this.operatorsManager = new OperatorsManager(this);
        
        this.init();
    }
    
    init() {
        this.setupEventListeners();
        this.loadConfig();
        this.settingsManager.load();
        this.integrationsSettings.load();
        this.mcpPanel.refresh();
        this.refreshMCPReadiness({ notify: true });
        // Default view is manual sessions; load initial data
        this.loadSessions('manual');

        // Poll for updates every 3 seconds to keep chats live without
        // interfering with non-chat views like Settings.
        this.pollInterval = setInterval(() => {
            // When in the Sessions view, refresh session list + active chat content
            if (this.activeSection === 'sessions') {
                this.loadSessions('manual');
                if (this.activeSessionId) {
                    this.loadSessionDetails(this.activeSessionId);
                }
            }

            if (this.activeSection === 'cost' && this.costManager && this.costManager.activePage !== 'rates') {
                this.costManager.load();
            }
        }, 3000);

        this.mcpHealthInterval = setInterval(() => {
            this.mcpPanel.refresh();
        }, 10000);
        this.mcpReadinessInterval = setInterval(() => {
            this.refreshMCPReadiness();
        }, 30000);
        this.setActiveSection('home');
        // The report page links back here with #laporan.
        if (window.location.hash === '#laporan') this.setActiveSection('laporan');
        this.homeManager.watchAssistant();
    }
    
    setupEventListeners() {
        const onNav = (event) => {
            const item = event.target.closest('.nav-item[data-nav]');
            if (!item) return;
            if (item.id === 'nav-settings') this.activeSettingsPage = 'llm';
            if (item.dataset.settingsPage) this.activeSettingsPage = item.dataset.settingsPage;
            this.setActiveSection(item.dataset.nav);
        };
        [document.querySelector('.sidebar'), document.getElementById('settings-tabs')].forEach((menu) => {
            if (menu) menu.addEventListener('click', onNav);
        });
        const readinessAction = document.getElementById('mcp-readiness-action');
        if (readinessAction) {
            readinessAction.addEventListener('click', () => this.openMCPReadinessAction());
        }

        const emptyNewSessionBtn = document.getElementById('empty-new-session-btn');
        if (emptyNewSessionBtn) {
            emptyNewSessionBtn.addEventListener('click', () => {
                this.setActiveSection('sessions');
                this.modals.showNewSession();
            });
        }
        // New session button
        const newSessionBtn = document.getElementById('new-session-btn');
        if (newSessionBtn) {
            newSessionBtn.addEventListener('click', () => {
                this.setActiveSection('sessions');
                this.modals.showNewSession();
            });
        }
        
        // Settings / MCP header buttons
        const settingsBtn = document.getElementById('settings-btn');
        if (settingsBtn) {
            settingsBtn.addEventListener('click', () => {
                this.activeSettingsPage = 'llm';
                this.setActiveSection('settings');
            });
        }
        const mcpBtn = document.getElementById('mcp-btn');
        if (mcpBtn) {
            mcpBtn.addEventListener('click', () => {
                this.setActiveSection('mcp');
            });
        }
        const logoutBtn = document.getElementById('logout-btn');
        if (logoutBtn) {
            logoutBtn.addEventListener('click', async () => {
                try {
                    await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' });
                } finally {
                    window.location.href = '/login';
                }
            });
        }

        // Collapsible sidebar + Quick Jump (Ctrl + K)
        this.initSidebarCollapse();
        this.initQuickJump();
        
        // Command input (textarea: Enter sends, Shift+Enter inserts newline)
        const commandInput = document.getElementById('command-input');
        if (commandInput) {
            const resizeInput = () => {
                if (commandInput.tagName !== 'TEXTAREA') return;
                commandInput.style.height = 'auto';
                commandInput.style.height = `${Math.min(commandInput.scrollHeight, 160)}px`;
            };
            commandInput.addEventListener('input', resizeInput);
            commandInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
                    e.preventDefault();
                    this.executeCommand();
                }
            });
        }
        
        // Execute button
        const executeBtn = document.getElementById('execute-btn');
        if (executeBtn) {
            executeBtn.addEventListener('click', () => {
                this.executeCommand();
            });
        }
        
        // Stop session button
        const stopSessionBtn = document.getElementById('stop-session-btn');
        if (stopSessionBtn) {
            stopSessionBtn.addEventListener('click', () => {
                this.stopSession();
            });
        }
        
        // Modal handlers
        const closeSessionModal = document.getElementById('close-session-modal');
        if (closeSessionModal) {
            closeSessionModal.addEventListener('click', () => {
                this.modals.hideNewSession();
            });
        }
        
        const cancelSessionBtn = document.getElementById('cancel-session-btn');
        if (cancelSessionBtn) {
            cancelSessionBtn.addEventListener('click', () => {
                this.modals.hideNewSession();
            });
        }
        
        const createSessionBtn = document.getElementById('create-session-btn');
        if (createSessionBtn) {
            createSessionBtn.addEventListener('click', () => {
                this.modals.createSession();
            });
        }
        
        // Close modals on outside click
        window.addEventListener('click', (e) => {
            const sessionModal = document.getElementById('new-session-modal');
            if (e.target === sessionModal) {
                this.modals.hideNewSession();
            }
        });
        
        // Debug toggle
        const debugToggle = document.getElementById('debug-toggle');
        if (debugToggle) {
            debugToggle.addEventListener('change', () => {
                this.updateDebugMode(debugToggle.checked);
            });
        }
        const thinkingToggle = document.getElementById('thinking-toggle');
        if (thinkingToggle) {
            thinkingToggle.addEventListener('change', () => {
                this.updateThinkingMode(thinkingToggle.checked);
            });
        }
        const generalSave = document.getElementById('general-save-btn');
        if (generalSave) {
            generalSave.addEventListener('click', () => this.saveGeneralLimits());
        }
        const generalReset = document.getElementById('general-reset-btn');
        if (generalReset) {
            generalReset.addEventListener('click', () => this.resetGeneralLimits());
        }
    }
    
    async loadConfig() {
        const data = await this.api.loadConfig();
        if (data && data.success) {
            this.uiDebugMode = data.ui_debug === true;
            this.uiThinkingMode = data.ui_thinking === true;
            const debugToggle = document.getElementById('debug-toggle');
            if (debugToggle) {
                debugToggle.checked = this.uiDebugMode;
            }
            const thinkingToggle = document.getElementById('thinking-toggle');
            if (thinkingToggle) {
                thinkingToggle.checked = this.uiThinkingMode;
            }
            this.generalDefaults = data.defaults || this.generalDefaults;
            this.fillGeneralLimits(data);
        }
    }

    fillGeneralLimits(data) {
        const fields = {
            'general-max-rounds': data.max_tool_iterations,
            'general-tool-result-chars': data.tool_result_chars,
            'general-trace-chars': data.trace_chars,
            'general-request-timeout': data.request_timeout_seconds,
        };
        Object.entries(fields).forEach(([id, value]) => {
            const input = document.getElementById(id);
            if (input && value != null && value !== '') {
                input.value = value;
            }
        });
    }

    async refreshVisibleTranscript() {
        if (this.activeSection === 'sessions' && this.activeSessionId) {
            await this.loadSessionDetails(this.activeSessionId);
        }
    }

    async refreshMCPReadiness({ notify = false } = {}) {
        const readiness = await this.api.getMCPReadiness();
        this.mcpReadiness = readiness;
        this.renderMCPReadiness(readiness);

        if (
            notify
            && readiness
            && !readiness.ready
            && readiness.code !== this.lastMCPAlertCode
            && window.toast
        ) {
            window.toast.error(
                `${readiness.title}. ${readiness.message}`,
                { key: 'mcp-readiness', duration: 12000 }
            );
        }
        this.lastMCPAlertCode = readiness && readiness.ready ? null : (readiness && readiness.code);
        return readiness;
    }

    renderMCPReadiness(readiness) {
        const banner = document.getElementById('mcp-readiness-banner');
        if (!banner) return;
        const show = Boolean(readiness && !readiness.ready);
        banner.hidden = !show;
        banner.classList.toggle('is-error', Boolean(show && readiness.severity === 'error'));
        if (!show) return;

        const title = document.getElementById('mcp-readiness-title');
        const message = document.getElementById('mcp-readiness-message');
        const action = document.getElementById('mcp-readiness-action');
        if (title) title.textContent = readiness.title || 'AI tools are not connected';
        if (message) message.textContent = readiness.message || 'Open settings to connect MCP.';
        if (action) action.textContent = readiness.action_label || 'Open connection setup';
    }

    openMCPReadinessAction() {
        const readiness = this.mcpReadiness || {};
        if (readiness.action_section === 'mcp') {
            this.setActiveSection('mcp');
            return;
        }

        if (this.settingsManager) {
            this.settingsManager.revealOpenWebUI = true;
        }
        this.activeSettingsPage = readiness.action_page || 'llm';
        this.setActiveSection('settings');
        this.setSettingsPage(this.activeSettingsPage);
        const anchorId = readiness.action_anchor || 'openwebui-mcp-card';
        window.setTimeout(() => {
            const target = document.getElementById(anchorId);
            if (target) {
                target.hidden = false;
                target.scrollIntoView({ behavior: 'smooth', block: 'start' });
                target.classList.add('settings-card-attention');
                window.setTimeout(() => target.classList.remove('settings-card-attention'), 2500);
            }
        }, 100);
    }
    
    async loadSessions(sessionType = 'manual') {
        const data = await this.api.loadSessions(sessionType);
        if (data.success) {
            // Filter out permanently deleted sessions
            const filteredSessions = data.sessions.filter(
                session => !this.sessionManager.deletedSessionIds.has(session.id)
            );
            this.sessionManager.updateSessions(filteredSessions);
        }
    }
    
    async loadSessionDetails(sessionId) {
        const data = await this.api.getSession(sessionId);
        
        if (data.success) {
            const session = data.session;
            this.sessionManager.sessions.set(sessionId, session);
            
            // Update UI
            const sessionTitle = document.getElementById('session-title');
            if (sessionTitle) {
                sessionTitle.textContent = session.name;
            }
            this.sessionManager.updateStatus(session.status);
            
            // Render terminal
            this.terminal.render(session);
        }
    }
    
    async switchToSession(sessionId) {
        await this.sessionManager.switchToSession(sessionId);
    }
    
    async executeCommand() {
        if (!this.activeSessionId) {
            if (window.toast) {
                window.toast.info('Create or select a session first.', { key: 'session' });
            }
            return;
        }
        
        const commandInput = document.getElementById('command-input');
        if (!commandInput) return;
        
        const command = commandInput.value.trim();
        
        if (!command) {
            return;
        }
        
        // Clear input
        commandInput.value = '';
        if (commandInput.tagName === 'TEXTAREA') {
            commandInput.style.height = 'auto';
        }
        
        // Show command in terminal immediately
        this.terminal.addCommand(command);
        
        // Execute command
        const data = await this.api.executeCommand(this.activeSessionId, command);
        
        if (data.success) {
            // Result will come via WebSocket
            // But we can also reload session to get the result
            setTimeout(() => {
                this.loadSessionDetails(this.activeSessionId);
            }, 500);
        } else {
            // Show error
            this.terminal.showError(null, data.error || 'Unknown error');
        }
    }
    
    async investigateDetection(detail) {
        if (!detail || !detail.id) return;
        const payload = detail.payload || {};
        const host = payload.hostname || detail.endpoint_id || '';
        const shortId = String(detail.id).length > 16 ? String(detail.id).slice(-12) : String(detail.id);
        const sessionName = host ? `Alert · ${host}` : `Alert · ${shortId}`;

        const lines = [
            'Investigate this CrowdStrike Falcon detection (read-only):',
            `- Alert: ${detail.description || detail.id}`,
            `- Falcon ID: ${detail.id}`,
        ];
        if (host) lines.push(`- Host: ${host}${detail.endpoint_id ? ` (aid: ${detail.endpoint_id})` : ''}`);
        if (detail.severity) lines.push(`- Severity: ${detail.severity}`);
        if (detail.finding && detail.finding.verdict) {
            lines.push(`- Current AI verdict: ${detail.finding.verdict.replace(/_/g, ' ')}`);
        }
        if (detail.file_hash) lines.push(`- SHA-256: ${detail.file_hash}`);
        const cti = detail.finding && detail.finding.cti;
        let hasCtiSignal = false;
        if (cti && !cti.error) {
            const wl = Array.isArray(cti.watchlist_matches) ? cti.watchlist_matches.filter(Boolean) : [];
            if (wl.length) {
                lines.push(`- Vareon Watchlist TA match: ${wl.join(', ')}`);
                hasCtiSignal = true;
            }
            const ctiHits = Array.isArray(cti.iocs) ? cti.iocs.filter((i) => i && i.status === 'found') : [];
            if (ctiHits.length) {
                const hitText = ctiHits.slice(0, 4).map((i) => `${String(i.ioc_type || 'ioc').toUpperCase()} ${i.value}`).join(', ');
                lines.push(`- Vareon IOC hits: ${hitText}`);
                hasCtiSignal = true;
            }
            const cves = Array.isArray(cti.cves) ? cti.cves.filter((c) => c && c.cve_id) : [];
            if (cves.length) {
                const cveText = cves.slice(0, 3).map((c) => {
                    const flags = [c.cisa_kev && 'KEV', c.in_techstack && 'in techstack'].filter(Boolean).join(', ');
                    return flags ? `${c.cve_id} (${flags})` : c.cve_id;
                }).join(', ');
                lines.push(`- Vareon CVEs: ${cveText}`);
                hasCtiSignal = true;
            }
            const ents = Array.isArray(cti.entities) ? cti.entities.filter((e) => e && e.name) : [];
            if (ents.length) {
                const entText = ents.slice(0, 3).map((e) => e.type ? `${e.name} [${e.type}]` : e.name).join(', ');
                lines.push(`- Vareon Entities: ${entText}`);
                hasCtiSignal = true;
            }
        }
        if (detail.finding && Array.isArray(detail.finding.decoded) && detail.finding.decoded.length) {
            lines.push(`- Decoded command payloads available: ${detail.finding.decoded.length}`);
        }
        if (hasCtiSignal) {
            lines.push('Correlate Falcon and NGSIEM telemetry with Vareon CTI tools (entity profile, hunt pack Sigma/SPL, CVE/TA crossref, and articles), verify the process tree, and summarize key IOCs and recommended next steps.');
        } else {
            lines.push('Correlate Falcon and NGSIEM telemetry, check relevant Vareon CTI context if available, verify the process tree, and summarize key IOCs.');
        }
        const prompt = lines.join('\n');

        const created = await this.api.createSession(sessionName, 'manual');
        if (!created || !created.success || !created.session || !created.session.id) {
            if (window.toast) {
                window.toast.error((created && created.error) || 'Could not create investigation session.', { key: 'session' });
            }
            return;
        }
        const sessionId = created.session.id;
        this.sessionManager.rememberOpen(sessionId);
        this.setActiveSection('sessions');
        await this.loadSessions();
        await this.sessionManager.switchToSession(sessionId);

        const commandInput = document.getElementById('command-input');
        if (commandInput) {
            commandInput.value = prompt;
            if (commandInput.tagName === 'TEXTAREA') {
                commandInput.style.height = 'auto';
                commandInput.style.height = `${Math.min(commandInput.scrollHeight, 160)}px`;
            }
            commandInput.focus();
            commandInput.setSelectionRange(prompt.length, prompt.length);
        }
        if (window.toast) {
            window.toast.info('Investigation session ready. Review the prompt and press Enter to run.', { key: 'session' });
        }
    }

    async stopSession() {
        if (!this.activeSessionId) {
            return;
        }
        
        await this.api.stopSession(this.activeSessionId);
    }
    
    async closeSession(sessionId) {
        await this.sessionManager.closeSession(sessionId);
    }
    
    setActiveSection(section) {
        const known = ['home', 'agent', 'detection', 'triage', 'laporan', 'sessions', 'cost', 'settings', 'mcp', 'audit', 'reports', 'operators'];
        if (!known.includes(section)) {
            console.warn('[AIController] Unknown section:', section);
            return;
        }

        // Unsaved edits on the Agent page: ask before leaving, and stay when the answer is no.
        if (this.activeSection === 'agent' && section !== 'agent' && this.agentManager && !this.agentManager.confirmLeave()) {
            return;
        }

        const previous = this.activeSection;
        this.activeSection = section;
        this.syncNav();

        const tabbed = ['sessions', 'cost', ...SETTINGS_SECTIONS];
        const tabsContainer = document.getElementById('tabs-container');
        if (tabsContainer) {
            tabsContainer.style.display = tabbed.includes(section) ? '' : 'none';
        }
        const sessionsGroup = document.getElementById('sessions-tab-group');
        const costGroup = document.getElementById('cost-tab-group');
        if (sessionsGroup) sessionsGroup.style.display = section === 'sessions' ? 'flex' : 'none';
        if (costGroup) costGroup.style.display = section === 'cost' ? 'flex' : 'none';
        const settingsTabs = document.getElementById('settings-tabs');
        if (settingsTabs) settingsTabs.style.display = SETTINGS_SECTIONS.includes(section) ? 'flex' : 'none';

        this.syncHeaderActions(section);

        const sessionContent = document.getElementById('session-content');
        const mcpContent = document.getElementById('mcp-content');
        const costContent = document.getElementById('cost-content');
        const noSessionMessage = document.getElementById('no-session-message');
        const reportsContent = document.getElementById('reports-content');
        const auditContent = document.getElementById('audit-content');
        const homeContent = document.getElementById('home-content');
        const triageContent = document.getElementById('triage-content');
        const detectionContent = document.getElementById('detection-content');
        const laporanContent = document.getElementById('laporan-content');
        const agentContent = document.getElementById('agent-content');
        const operatorsContent = document.getElementById('operators-content');

        if (section !== 'settings') {
            this.hideSettingsPages();
        }

        const show = (element, display) => {
            if (element) element.style.display = display;
        };
        show(costContent, section === 'cost' ? 'flex' : 'none');
        show(reportsContent, section === 'reports' ? 'flex' : 'none');
        show(auditContent, section === 'audit' ? 'flex' : 'none');
        show(homeContent, section === 'home' ? 'flex' : 'none');
        show(triageContent, section === 'triage' ? 'flex' : 'none');
        show(detectionContent, section === 'detection' ? 'flex' : 'none');
        show(laporanContent, section === 'laporan' ? 'flex' : 'none');
        show(agentContent, section === 'agent' ? 'flex' : 'none');
        show(operatorsContent, section === 'operators' ? 'flex' : 'none');
        show(mcpContent, section === 'mcp' ? 'flex' : 'none');
        show(sessionContent, 'none');
        show(noSessionMessage, 'none');

        if (section === 'sessions') {
            show(sessionContent, this.activeSessionId ? 'flex' : 'none');
            show(noSessionMessage, this.activeSessionId ? 'none' : 'flex');
        } else if (section === 'reports') {
            if (this.reportsManager) this.reportsManager.load();
        } else if (section === 'laporan') {
            if (this.laporanManager) this.laporanManager.load();
        } else if (section === 'audit') {
            if (this.auditManager) this.auditManager.load();
        } else if (section === 'home') {
            if (this.homeManager) this.homeManager.load();
        } else if (section === 'triage') {
            if (this.triageManager) this.triageManager.load();
        } else if (section === 'detection') {
            if (this.detectionsManager) this.detectionsManager.load();
        } else if (section === 'agent') {
            if (this.agentManager) this.agentManager.load();
        } else if (section === 'operators') {
            if (this.operatorsManager) this.operatorsManager.load();
        } else if (section === 'cost') {
            document.querySelectorAll('button.tab[data-session-id]').forEach((tab) => {
                tab.classList.remove('active');
            });
            if (this.costManager) {
                this.costManager.setPage(this.costManager.activePage || 'overview');
                this.costManager.load();
            }
            if (this.activeSessionId) {
                this.wsManager.disconnect(this.activeSessionId);
            }
        } else if (section === 'settings') {
            document.querySelectorAll('button.tab[data-session-id]').forEach((tab) => {
                tab.classList.remove('active');
            });
            this.setSettingsPage(this.activeSettingsPage);
            this.settingsManager.load();
            if (this.integrationsSettings) this.integrationsSettings.load();
            if (this.activeSessionId) {
                this.wsManager.disconnect(this.activeSessionId);
            }
        } else if (section === 'mcp') {
            show(mcpContent, 'flex');
            this.mcpPanel.load();
            if (this.activeSessionId) {
                this.wsManager.disconnect(this.activeSessionId);
            }
        }

        if (previous === 'home' && section !== 'home' && this.homeManager) {
            this.homeManager.stop();
        }
        if (previous === 'triage' && section !== 'triage' && this.triageManager) {
            this.triageManager.stop();
        }
        if (previous === 'detection' && section !== 'detection' && this.detectionsManager) {
            this.detectionsManager.stop();
        }
    }

    syncNav() {
        document.querySelectorAll('.nav-item[data-nav]').forEach((item) => {
            let on = item.dataset.nav === this.activeSection;
            if (item.id === 'nav-settings') {
                on = SETTINGS_SECTIONS.includes(this.activeSection);
            } else if (on && item.dataset.settingsPage) {
                on = item.dataset.settingsPage === this.activeSettingsPage;
            }
            item.classList.toggle('active', on);
        });
    }

    syncHeaderActions(section) {
        const newSessionBtn = document.getElementById('new-session-btn');
        if (newSessionBtn) {
            newSessionBtn.hidden = section !== 'sessions';
        }
        const title = document.getElementById('header-section-title');
        if (title) {
            title.textContent = SECTION_LABELS[section] || 'SOC workspace';
        }
    }

    initSidebarCollapse() {
        const sidebar = document.querySelector('.sidebar');
        const btn = document.getElementById('sidebar-collapse-btn');
        if (!sidebar || !btn) return;
        const apply = (collapsed) => {
            sidebar.classList.toggle('is-collapsed', collapsed);
            btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
            btn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
            btn.setAttribute('aria-label', btn.title);
        };
        let saved = false;
        try { saved = localStorage.getItem(SIDEBAR_COLLAPSE_KEY) === '1'; } catch (_) {}
        apply(saved);
        btn.addEventListener('click', () => {
            const next = !sidebar.classList.contains('is-collapsed');
            apply(next);
            try { localStorage.setItem(SIDEBAR_COLLAPSE_KEY, next ? '1' : '0'); } catch (_) {}
        });
    }

    initQuickJump() {
        const modal = document.getElementById('quick-jump-modal');
        const input = document.getElementById('quick-jump-input');
        const list = document.getElementById('quick-jump-list');
        const trigger = document.getElementById('quick-jump-btn');
        if (!modal || !input || !list) return;

        let activeIndex = 0;
        let currentItems = [];

        const close = () => {
            modal.style.display = 'none';
        };

        const runItem = (item) => {
            if (!item) return;
            close();
            if (item.detectionId && this.detectionsManager) {
                this.detectionsManager.select(item.detectionId);
                this.setActiveSection('detection');
                return;
            }
            if (item.settingsPage) this.activeSettingsPage = item.settingsPage;
            this.setActiveSection(item.section);
        };

        const render = (query) => {
            const term = String(query || '').trim().toLowerCase();
            const pages = QUICK_JUMP_PAGES.filter((p) => !term || `${p.label} ${p.hint}`.toLowerCase().includes(term));
            const detRows = (this.detectionsManager && Array.isArray(this.detectionsManager.rows)) ? this.detectionsManager.rows : [];
            const detHits = detRows
                .filter((d) => !term || `${d.id || ''} ${d.description || ''} ${d.hostname || ''} ${d.severity || ''}`.toLowerCase().includes(term))
                .slice(0, term ? 8 : 4)
                .map((d) => ({
                    label: d.description || d.id,
                    hint: `${d.hostname || d.endpoint_id || 'alert'} · ${d.severity || ''}`.trim(),
                    detectionId: d.id,
                }));
            currentItems = [...pages, ...detHits];
            activeIndex = 0;
            list.replaceChildren();
            if (!currentItems.length) {
                const empty = document.createElement('li');
                empty.className = 'quick-jump-empty';
                empty.textContent = 'No matching pages or alerts.';
                list.append(empty);
                return;
            }
            currentItems.forEach((item, idx) => {
                const li = document.createElement('li');
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = `quick-jump-item${idx === activeIndex ? ' is-active' : ''}`;
                const title = document.createElement('span');
                title.className = 'quick-jump-label';
                title.textContent = item.label;
                const hint = document.createElement('span');
                hint.className = 'quick-jump-hint';
                hint.textContent = item.hint;
                btn.append(title, hint);
                btn.addEventListener('click', () => runItem(item));
                li.append(btn);
                list.append(li);
            });
        };

        const open = () => {
            modal.style.display = 'flex';
            input.value = '';
            render('');
            window.setTimeout(() => input.focus(), 10);
        };

        if (trigger) trigger.addEventListener('click', open);
        modal.addEventListener('click', (e) => { if (e.target === modal) close(); });
        input.addEventListener('input', () => render(input.value));
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') { close(); return; }
            if (!currentItems.length) return;
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                activeIndex = (activeIndex + (e.key === 'ArrowDown' ? 1 : -1) + currentItems.length) % currentItems.length;
                list.querySelectorAll('.quick-jump-item').forEach((el, idx) => el.classList.toggle('is-active', idx === activeIndex));
            } else if (e.key === 'Enter') {
                e.preventDefault();
                runItem(currentItems[activeIndex]);
            }
        });
        window.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                if (modal.style.display === 'flex') close();
                else open();
            } else if (e.key === 'Escape' && modal.style.display === 'flex') {
                close();
            }
        });
    }

    hideSettingsPages() {
        document.querySelectorAll('[data-settings-page-content]').forEach((panel) => {
            panel.style.display = 'none';
        });
    }

    setSettingsPage(pageId) {
        const tabs = Array.from(document.querySelectorAll('.nav-item[data-settings-page]'));
        const pages = tabs.map((tab) => tab.dataset.settingsPage);
        if (!pageId || !pages.includes(pageId)) {
            pageId = pages.includes(this.activeSettingsPage) ? this.activeSettingsPage : pages[0];
        }
        this.activeSettingsPage = pageId || 'llm';
        this.syncNav();
        document.querySelectorAll('[data-settings-page-content]').forEach((panel) => {
            panel.style.display = panel.dataset.settingsPageContent === this.activeSettingsPage ? 'flex' : 'none';
        });
    }
    
    showSettings() {
        this.setActiveSection('settings');
    }

    updateMCPHealthIndicator(state, running) {
        const cls = running ? 'health-ok' : (state === 'unhealthy' ? 'health-bad' : 'health-unknown');
        ['mcp-health-dot', 'nav-mcp-dot'].forEach((id) => {
            const el = document.getElementById(id);
            if (!el) return;
            el.className = `health-dot ${cls}`;
            el.title = running ? 'MCP server running' : 'MCP server stopped';
        });
    }
    
    async updateDebugMode(enabled) {
        this.uiDebugMode = enabled;
        
        const data = await this.api.updateConfig({ ui_debug: enabled });
        if (data.success) {
            await this.refreshVisibleTranscript();
            if (window.toast) {
                window.toast.success(
                    enabled ? 'Debug mode on — full JSON will be shown.' : 'Debug mode off — replies only.',
                    { key: 'ui' }
                );
            }
        } else {
            console.error('Failed to update debug mode:', data);
            if (window.toast) {
                window.toast.error(data.error || 'Could not save debug mode', { key: 'ui' });
            }
        }
    }

    async updateThinkingMode(enabled) {
        this.uiThinkingMode = enabled;
        const data = await this.api.updateConfig({ ui_thinking: enabled });
        if (data.success) {
            await this.refreshVisibleTranscript();
            if (window.toast) {
                window.toast.success(
                    enabled
                        ? 'Thinking view on — decisions and MCP tools will be shown.'
                        : 'Thinking view off.',
                    { key: 'ui' }
                );
            }
        } else if (window.toast) {
            window.toast.error(data.error || 'Could not save thinking view', { key: 'ui' });
        }
    }

    async saveGeneralLimits(message) {
        const numberValue = (id) => Number((document.getElementById(id) || {}).value);
        const payload = {
            max_tool_iterations: numberValue('general-max-rounds'),
            tool_result_chars: numberValue('general-tool-result-chars'),
            trace_chars: numberValue('general-trace-chars'),
            request_timeout_seconds: numberValue('general-request-timeout'),
        };
        const data = await this.api.updateConfig(payload);
        if (data && data.success) {
            if (data.defaults) {
                this.generalDefaults = data.defaults;
            }
            this.fillGeneralLimits(data);
            if (window.toast) {
                window.toast.success(message || 'Investigation limits saved.', { key: 'ui' });
            }
        } else if (window.toast) {
            window.toast.error((data && (data.error || data.detail)) || 'Could not save limits', { key: 'ui' });
        }
    }

    async resetGeneralLimits() {
        this.fillGeneralLimits(this.generalDefaults);
        await this.saveGeneralLimits('Investigation limits restored to defaults.');
    }
}

// Initialize when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    try {
        console.log('[AIController] Initializing...');
        window.controller = new AIController();
        console.log('[AIController] Initialized successfully');
    } catch (error) {
        console.error('[AIController] Initialization error:', error);
        // Show error to user
        const contentArea = document.querySelector('.content-area');
        if (contentArea) {
            contentArea.innerHTML = `
                <div class="init-error">
                    <h2>Error Initializing Application</h2>
                    <p>${error.message}</p>
                    <p>Please check the browser console for more details.</p>
                </div>
            `;
        }
    }
});
