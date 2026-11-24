// New-session modal

class ModalManager {
    constructor(controller) {
        this.controller = controller;
        const nameInput = document.getElementById('session-name');
        if (nameInput) {
            nameInput.addEventListener('keydown', (event) => {
                if (event.key === 'Enter') {
                    event.preventDefault();
                    this.createSession();
                }
            });
        }
    }

    showNewSession() {
        const modal = document.getElementById('new-session-modal');
        const nameInput = document.getElementById('session-name');
        if (modal) modal.style.display = 'flex';
        if (nameInput) {
            nameInput.value = '';
            nameInput.focus();
        }
    }

    hideNewSession() {
        const modal = document.getElementById('new-session-modal');
        if (modal) modal.style.display = 'none';
    }

    async createSession() {
        const nameInput = document.getElementById('session-name');
        if (!nameInput) return;
        // An empty name is allowed; the server assigns a random id.
        const name = nameInput.value.trim() || null;
        const data = await this.controller.api.createSession(name, 'manual');
        if (data.success) {
            this.hideNewSession();
            if (data.session && data.session.id) {
                this.controller.sessionManager.rememberOpen(data.session.id);
            }
            await this.controller.loadSessions();
            if (data.session && data.session.id) {
                await this.controller.sessionManager.switchToSession(data.session.id);
            }
        } else if (window.toast) {
            window.toast.error(data.error || 'Could not create session', { key: 'session' });
        }
    }
}
