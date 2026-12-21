// API client for AI Controller backend

class APIClient {
    async _fetch(url, options = {}) {
        const response = await fetch(url, { credentials: 'same-origin', ...options });
        if (response.status === 401 && !String(url).includes('/api/auth/')) {
            window.location.href = '/login';
            throw new Error('Authentication required');
        }
        return response;
    }

    /**
     * Load UI configuration (e.g., debug mode).
     */
    async loadConfig() {
        try {
            const response = await this._fetch('/api/config');
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.warn('Failed to load UI config:', error);
            return { success: false, ui_debug: false };
        }
    }

    /**
     * Update UI configuration.
     */
    async updateConfig(config) {
        try {
            const response = await this._fetch('/api/config', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(config)
            });
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error updating config:', error);
            return { success: false, error: error.message };
        }
    }

    /**
     * Load all sessions.
     */
    async loadSessions(sessionType = null) {
        try {
            let url = '/api/sessions';
            if (sessionType) {
                url += `?session_type=${sessionType}`;
            }
            const response = await this._fetch(url);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error loading sessions:', error);
            return { success: false, sessions: [] };
        }
    }

    /**
     * Get session details by ID.
     */
    async getSession(sessionId) {
        try {
            const response = await this._fetch(`/api/sessions/${sessionId}`);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error loading session details:', error);
            return { success: false };
        }
    }

    /**
     * Create a new session.
     */
    async createSession(name, sessionType = 'manual') {
        try {
            const response = await this._fetch('/api/sessions', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    name,
                    session_type: sessionType,
                })
            });
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(`HTTP ${response.status}: ${errorText}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error creating session:', error);
            return { success: false, error: error.message };
        }
    }

    /**
     * Execute a command in a session.
     */
    async executeCommand(sessionId, command) {
        try {
            const response = await this._fetch(`/api/sessions/${sessionId}/execute`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ command })
            });
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(`HTTP ${response.status}: ${errorText}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error executing command:', error);
            return { success: false, error: error.message };
        }
    }

    /**
     * Stop a running session.
     */
    async stopSession(sessionId) {
        try {
            const response = await this._fetch(`/api/sessions/${sessionId}/stop`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                }
            });
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(`HTTP ${response.status}: ${errorText}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error stopping session:', error);
            return { success: false, error: error.message };
        }
    }

    /**
     * Delete a session.
     */
    async renameSession(sessionId, name) {
        const response = await this._fetch(`/api/sessions/${sessionId}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name }),
        });
        if (response.ok) {
            return await response.json();
        }
        const data = await response.json().catch(() => ({}));
        return { success: false, error: data.detail || 'Failed to rename session' };
    }

    async deleteSession(sessionId) {
        try {
            const response = await this._fetch(`/api/sessions/${sessionId}`, {
                method: 'DELETE',
                headers: {
                    'Content-Type': 'application/json'
                }
            });
            
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(`HTTP ${response.status}: ${errorText}`);
            }
            
            const data = await response.json();
            return data;
        } catch (error) {
            console.error('Error deleting session:', error);
            return { success: false, error: error.message };
        }
    }

    async request(url, options = {}) {
        const response = await this._fetch(url, options);
        if (!response.ok) {
            const errorText = await response.text();
            let message = `HTTP ${response.status}: ${errorText}`;
            try {
                const parsed = JSON.parse(errorText);
                if (parsed && parsed.detail) {
                    message = typeof parsed.detail === 'string'
                        ? parsed.detail
                        : JSON.stringify(parsed.detail);
                }
            } catch (_unused) {
                // Keep the raw status + body when the error is not JSON.
            }
            throw new Error(message);
        }
        return response.json();
    }

    async getLLMProviders() {
        try {
            return await this.request('/api/llm/providers');
        } catch (error) {
            console.error('Error loading LLM providers:', error);
            return { success: false, providers: [], error: error.message };
        }
    }

    async getLLMSettings() {
        try {
            return await this.request('/api/llm/settings');
        } catch (error) {
            console.error('Error loading LLM settings:', error);
            return { success: false, settings: {}, error: error.message };
        }
    }

    async saveLLMSettings(settings) {
        try {
            return await this.request('/api/llm/settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(settings),
            });
        } catch (error) {
            console.error('Error saving LLM settings:', error);
            return { success: false, error: error.message };
        }
    }

    async testLLMProvider(payload) {
        try {
            return await this.request('/api/llm/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload || {}),
            });
        } catch (error) {
            console.error('Error testing LLM provider:', error);
            return { success: false, ok: false, message: error.message };
        }
    }

    async listLLMModels(payload) {
        try {
            return await this.request('/api/llm/models', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload || {}),
            });
        } catch (error) {
            console.error('Error listing LLM models:', error);
            return { success: false, models: [], message: error.message };
        }
    }

    async testLLMModel(payload) {
        try {
            return await this.request('/api/llm/test-model', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload || {}),
            });
        } catch (error) {
            console.error('Error testing LLM model:', error);
            return { success: false, ok: false, message: error.message };
        }
    }

    async getOpenWebUIMCPStatus(verify = false) {
        try {
            return await this.request(`/api/llm/openwebui-mcp/status?verify=${verify ? 'true' : 'false'}`);
        } catch (error) {
            return { success: false, error: error.message, activity: [] };
        }
    }

    async getMCPReadiness() {
        try {
            return await this.request('/api/llm/mcp-readiness');
        } catch (error) {
            return {
                success: false,
                ready: false,
                severity: 'error',
                title: 'Could not check MCP readiness',
                message: error.message,
                action_label: 'Open MCP Server',
                action_section: 'mcp',
            };
        }
    }

    async connectOpenWebUIMCP(publicUrl) {
        try {
            return await this.request('/api/llm/openwebui-mcp/connect', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ public_url: publicUrl }),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async disconnectOpenWebUIMCP() {
        try {
            return await this.request('/api/llm/openwebui-mcp/disconnect', { method: 'POST' });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async clearOpenWebUIMCPActivity() {
        try {
            return await this.request('/api/llm/openwebui-mcp/activity', { method: 'DELETE' });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getMCPHealth() {
        try {
            return await this.request('/api/mcp/health');
        } catch (error) {
            return { success: false, running: false, status: 'unreachable', last_error: error.message };
        }
    }

    async getMCPSettings() {
        try {
            return await this.request('/api/mcp/settings');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async saveMCPSettings(settings) {
        try {
            return await this.request('/api/mcp/settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(settings),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async mcpAction(action) {
        try {
            return await this.request(`/api/mcp/${action}`, { method: 'POST' });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getIntegrations() {
        try {
            return await this.request('/api/integrations');
        } catch (error) {
            return { success: false, integrations: [], error: error.message };
        }
    }

    async testIntegration(integrationId) {
        try {
            return await this.request(`/api/integrations/${encodeURIComponent(integrationId)}/test`, {
                method: 'POST',
            });
        } catch (error) {
            return { success: false, ok: false, level: 'error', error: error.message, message: error.message };
        }
    }

    async loadUsage() {
        try {
            return await this.request('/api/usage');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async listReports() {
        try {
            return await this.request('/api/reports');
        } catch (error) {
            return { success: false, error: error.message, reports: [] };
        }
    }

    async listSavedReports() {
        try {
            return await this.request('/api/saved-reports');
        } catch (error) {
            return { success: false, error: error.message, reports: [] };
        }
    }

    async deleteSavedReport(reportId) {
        try {
            return await this.request(`/api/saved-reports/${encodeURIComponent(reportId)}`, { method: 'DELETE' });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async readReport(sessionId, entryId) {
        try {
            return await this.request(
                `/api/reports/${encodeURIComponent(sessionId)}/${encodeURIComponent(entryId)}`,
            );
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getAudit() {
        try {
            return await this.request('/api/audit');
        } catch (error) {
            return { success: false, error: error.message, events: [] };
        }
    }

    async getDetections({ filter = 'all', q = '', severity = '', falconStatus = '', limit = 50, offset = 0 } = {}) {
        try {
            const params = new URLSearchParams({ filter, limit: String(limit), offset: String(offset) });
            if (q) params.set('q', q);
            if (severity) params.set('severity', severity);
            if (falconStatus) params.set('falcon_status', falconStatus);
            return await this.request(`/api/detections?${params.toString()}`);
        } catch (error) {
            return { success: false, error: error.message, detections: [] };
        }
    }

    async getDetection(detectionId) {
        try {
            return await this.request(`/api/detections/${encodeURIComponent(detectionId)}`);
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getAgent() {
        try {
            return await this.request('/api/agent');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async saveSoul(body) {
        try {
            return await this.request('/api/agent/soul', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async createSkill(body) {
        try {
            return await this.request('/api/agent/skills', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async updateSkill(name, body) {
        try {
            return await this.request(`/api/agent/skills/${encodeURIComponent(name)}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async deleteSkill(name, digest) {
        try {
            return await this.request(`/api/agent/skills/${encodeURIComponent(name)}?digest=${encodeURIComponent(digest)}`, {
                method: 'DELETE',
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getAgentHistory(target) {
        try {
            return await this.request(`/api/agent/history/${encodeURIComponent(target)}`);
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getAgentVersion(target, version) {
        try {
            return await this.request(`/api/agent/history/${encodeURIComponent(target)}/${encodeURIComponent(version)}`);
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async restoreAgentVersion(target, version) {
        try {
            return await this.request(`/api/agent/history/${encodeURIComponent(target)}/restore`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ version }),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getSkillPrompt(name) {
        try {
            return await this.request(`/api/agent/skills/${encodeURIComponent(name)}/prompt`);
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getTriageSummary() {
        try {
            return await this.request('/api/triage/summary');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getDetectionDaily(days = 7) {
        try {
            return await this.request(`/api/detection-store/daily?days=${encodeURIComponent(days)}`);
        } catch (error) {
            console.error('Failed to load alerts per day:', error);
            return { success: false, error: error.message };
        }
    }

    async getDetectionStoreSummary() {
        try {
            return await this.request('/api/detection-store/summary');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getEdrConfig() {
        try {
            return await this.request('/api/integrations/edr/config');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    /* Saves the Falcon API client, then tests it. Resolves to { success, config, test } or { success: false, error }. */
    async saveEdrConfig(values) {
        try {
            return await this.request('/api/integrations/edr/config', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(values),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getIntelConfig() {
        try {
            return await this.request('/api/integrations/intel/config');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    /* Saves the threat-intel keys. Resolves to { success, config } or { success: false, error }. */
    async saveIntelConfig(values) {
        try {
            return await this.request('/api/integrations/intel/config', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(values),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async checkVareon() {
        try {
            return await this.request('/api/integrations/intel/vareon/check', { method: 'POST' });
        } catch (error) {
            return { success: false, ok: false, error: error.message, message: error.message };
        }
    }

    async lookupVareon(iocType, value) {
        try {
            return await this.request('/api/integrations/intel/vareon/lookup', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ioc_type: iocType || 'auto', value: value || '' }),
            });
        } catch (error) {
            return { success: false, found: false, status: 'error', summary: error.message, error: error.message };
        }
    }

    /* Queue a finished alert for triage again. Resolves to { success, job_id } or { success: false, error }. */
    async retriageDetection(detectionId) {
        try {
            return await this.request(`/api/triage/detections/${encodeURIComponent(detectionId)}/retriage`, { method: 'POST' });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async getTriageService() {
        try {
            return await this.request('/api/triage/service');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async controlTriage(part, action) {
        try {
            return await this.request(`/api/triage/service/${part}/${action}`, { method: 'POST' });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async updateTriageSettings(settings) {
        try {
            return await this.request('/api/triage/service/settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(settings),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    /* Jobs that are not finished successfully: waiting, running, or failed. Newest first. */
    async getTriageOpenJobs() {
        try {
            const parts = await Promise.all(
                ['running', 'queued', 'failed'].map((state) => this.request(`/api/triage/jobs?state=${state}&limit=100`))
            );
            return parts.flatMap((part) => part.jobs || []);
        } catch (error) {
            return [];
        }
    }

    async getOperator() {
        try {
            return await this.request('/api/operators');
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async updateOperator(payload) {
        try {
            const response = await this._fetch('/api/operators', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload || {}),
            });
            const data = await response.json();
            if (!response.ok) {
                return {
                    success: false,
                    errors: (data && data.errors) || {},
                    detail: data && data.detail,
                    error: (data && data.detail) || 'Could not save the operator.',
                };
            }
            return data;
        } catch (error) {
            return { success: false, error: error.message, errors: {} };
        }
    }

    async updateUsagePricing(payload) {
        try {
            return await this.request('/api/usage/pricing', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async _requestDecision(url, body) {
        try {
            return await this.request(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
        } catch (error) {
            return { success: false, error: error.message };
        }
    }
}
