# CSS

Styles of the web console, split by purpose.

## Files, in the order `index.html` loads them

| File | What it styles |
| --- | --- |
| `tokens.css` | Design tokens (colors, type, radius, shadows) and the four themes: `U-Theme` (`data-theme="u"`), `FT-Theme` (`ft`), `B-Theme` (`b`), `M-Theme` (`m`) |
| `base.css` | Reset, body, container, the `:focus-visible` ring |
| `layout.css` | Sidebar, navigation, header, content area, empty states |
| `buttons.css` | `.btn` and its variants and sizes |
| `tabs.css` | Section tabs and badges |
| `session_tabs.css` | The browser-style tab bar of the Sessions page |
| `status.css` | Status badges (pending, running, completed, failed, stopped) |
| `terminal.css` | Chat terminal output and the command input |
| `modal.css` | Dialogs |
| `settings.css` | Settings pages and forms |
| `integrations.css` | The Integrations page |
| `appearance.css` | The theme picker |
| `toast.css` | Toasts, bottom right |
| `scrollbar.css` | Scrollbars |
| `cost.css` | The Cost page |
| `pages.css` | Shared page parts: headings, tables, filters |
| `triage.css` | The Triage page |
| `home.css` | The Home page and the assistant card in the sidebar |

`login.css` and `setup.css` belong to the sign-in page and the setup wizard, which load their own styles.

## Making changes

- **New theme:** add a `html[data-theme="…"]` block in `tokens.css` and a card on the Appearance page.
- Use the semantic tokens from `tokens.css`, never a hex color: a test fails on a hard-coded color outside `tokens.css`, and every theme stays in sync.
- Each stylesheet link in `index.html` carries `?v=N`. Raise it when you change the file, so browsers reload it.
