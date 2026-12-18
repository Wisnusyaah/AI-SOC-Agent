const Appearance = (() => {
    const STORAGE_KEY = 'samigpt.appearance';
    const MODES = ['dark', 'light'];
    const DEFAULT_MODE = 'dark';

    function normalizeMode(raw) {
        if (raw === 'light' || raw === 'b') {
            return 'light';
        }
        return DEFAULT_MODE;
    }

    function readMode() {
        try {
            const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
            if (stored && typeof stored.mode === 'string') {
                return normalizeMode(stored.mode);
            }
        } catch (err) {
            /* keep default */
        }
        return DEFAULT_MODE;
    }

    function resolveTheme(mode) {
        return normalizeMode(mode);
    }

    function syncControls(mode) {
        document.querySelectorAll('input[name="appearance-theme"]').forEach((input) => {
            input.checked = input.value === mode;
        });
        document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
            const active = button.dataset.themeToggle === mode;
            button.classList.toggle('is-active', active);
            button.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
    }

    function apply(mode) {
        const theme = resolveTheme(mode);
        document.documentElement.dataset.theme = theme;
        document.documentElement.dataset.appearanceMode = theme;
        syncControls(theme);
    }

    function persist(mode) {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify({ mode }));
        } catch (err) {
            /* storage unavailable */
        }
    }

    function setMode(mode) {
        const next = MODES.includes(mode) ? mode : normalizeMode(mode);
        persist(next);
        apply(next);
    }

    function bindControls() {
        const picker = document.querySelector('.theme-picker');
        if (picker) {
            picker.addEventListener('change', (event) => {
                const input = event.target.closest('input[name="appearance-theme"]');
                if (!input) {
                    return;
                }
                setMode(input.value);
            });
        }
        document.addEventListener('click', (event) => {
            const button = event.target.closest('[data-theme-toggle]');
            if (!button) {
                return;
            }
            setMode(button.dataset.themeToggle);
        });
        syncControls(readMode());
    }

    function init() {
        apply(readMode());
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', bindControls);
        } else {
            bindControls();
        }
    }

    init();

    return { setMode, readMode, resolveTheme };
})();
