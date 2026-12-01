# Agent menu: edit soul and skills from the web - design

Status: waiting for approval. Date: 2026-12-01.

## Intent and why

The agent's behaviour lives in `agent/soul.md` and `agent/skills/*.md`. The user wants to **edit the soul and the skills, and add new skills**, from the web console, without opening files. A boss or analyst who does not know the file format must be able to do it, and a mistake must not stop triage (one broken file fails every job).

## Goals

- A new menu **Agent** (sidebar group "AI") with two tabs: **Soul** and **Skills**.
- Edit the soul as plain text.
- Create, edit and delete skills with a **form**. The app writes the file.
- Nothing can be saved that the worker cannot read.
- Every previous version is kept and can be restored.
- Saved changes apply to the next triage job, as today.

## Non-goals

Editing the fixed rules (read only, verdict definitions, language, answer format); trying a skill on an alert before saving; versions in the database; per-user permissions; editing skill files as raw text in the web; linking a finding to the exact old skill text in the Detection page.

## Anti-goals

- A save that leaves triage failing.
- An edit that silently overwrites a change made by someone else or by hand.
- A form that lets the page write anywhere outside the `agent/` folder.

## Approaches considered

- A raw text editor: small, but the editor must know the format.
- **B form editor (chosen by the user)**: the format cannot be broken and a non-developer can use it.
- C store in the database with versions: much bigger, and changes how skills load.

## Design

### The page

```
Agent   [Soul] [Skills]

Skills                      | Skill: dlp-removal
  10  dlp-removal           | Urutan [10]   Nama [dlp-removal]
  50  custom-ioa            | Cocok jika salah satu:
  --  default               |   [rule_group_name v] [*DLP*]            [x]
  [+ Skill baru]            |   [+ kondisi]
                            | Konteks [.................................]
                            | Daftar cek
                            |   wajib  id         pertanyaan
                            |    [x]   [aktor]    [Siapa yang ...?]  [^][v][x]
                            |   [+ cek]
                            | [Simpan] [Hapus]   [Riwayat] [Lihat prompt]
```

- **Soul tab**: one text box, Simpan, Riwayat.
- **Skill form**
  - Urutan 1-99 (lower is tried first) and Nama. The file is `agent/skills/<urutan>-<nama>.md`; changing either renames it.
  - Match rows: field (list: `name`, `rule_group_name`, `rule_instance_name`, `tactic`, `technique`, `filename`, or "lainnya" typed by hand) and a pattern where `*` is a wildcard. At least one row; any row matching is enough.
  - Konteks: free text.
  - Checks: wajib checkbox, id, question; add, remove, move up and down. 1 to 30 checks.
- **`default`** is always listed last. Only its context and checks can be edited. It cannot be deleted, renamed or given match rows.
- **Lihat prompt**: the full system prompt the model receives with the saved soul and this skill, read only. This is where the fixed rules can be read.
- Saving shows what will change: if no check is mandatory, a warning "tanpa cek wajib, verdict tidak pernah diturunkan" (allowed).
- A skill file broken by hand editing is listed with its error. It cannot be edited in the form; it can be deleted or replaced by restoring an earlier version.
- Labels on this page are in Bahasa Indonesia, like the agent output.

### Rules checked before saving (server)

| Field | Rule |
| --- | --- |
| Nama | `a-z`, `0-9`, `-`, 1-40 characters, unique |
| Urutan | whole number 1-99 |
| Match | field `a-z0-9_`, 1-40; pattern 1-200 characters, one line |
| Konteks | up to 4,000 characters; no line `## Checks` |
| Check id | `a-z0-9_`, 1-40, unique in the skill |
| Question | 1-300 characters, one line |
| Soul | 1-8,000 characters |

The server builds the file, **reads it back with the same loader the worker uses**, and writes it only if that succeeds. Writes are atomic (temporary file, then replace).

Every request that changes a file carries the version (digest) the editor was showing. If the file changed since, the save is refused: "File sudah berubah, muat ulang."

### History

Before a file is overwritten, renamed or deleted, its content is copied to `agent/history/<soul or skill name>/<YYYYMMDD-HHMMSS>-<digest>.md`. The digest is the same one a finding stores as `skill_hash`, so the text behind an old result can be found. **Riwayat** lists versions (time, digest), shows one, and restores it (which itself saves the current one first). Deleted skills stay restorable from the history list.

### Audit

Each create, save, delete and restore is written to the audit log (who, when, what, old and new digest) and shown on the Audit page.

### API

`/api/agent` (read: soul, skills with errors, deleted skills that have history), `PUT /api/agent/soul`, `POST /api/agent/skills`, `PUT` and `DELETE /api/agent/skills/{name}`, `GET /api/agent/history/{target}` and `/{version}`, `POST /api/agent/history/{target}/restore`, `GET /api/agent/skills/{name}/prompt`. The existing sign-in protects all of them (the session cookie is `SameSite=Strict`). The client sends names, never file paths; names and version ids are validated before touching the disk.

### Code

`src/triage/agent_files.py` (compose, validate, write, history), `web/routes_agent.py`, `web/static/agent.js`, `css/agent.css`. The loader (`skills.py`) stays the single reader.

### Docker

`docker-compose.yml` gets a volume for `/app/agent`, otherwise edits are lost when the container is rebuilt.

## Constraints

Existing stack (FastAPI, vanilla JS, `textContent` only, colors from theme tokens). No database change. Files stay readable and editable by hand; comments someone typed by hand inside the front matter or the checks list are not kept when the form saves (the previous version stays in history).

## Tests

Compose then load round trip (including quotes, colons and non-ASCII in every field); each validation rule; refused save leaves the file untouched; stale version refused; history on save, rename, delete and restore; `default` protections; names that try to leave the folder; broken file listed with its error; API needs sign-in; audit entries; page markers and no HTML insertion; browser check on the demo server.

## My calls (check these)

- Delete is included (except `default`), with restore. The user asked for edit and add.
- History and restore, audit entries, "Lihat prompt".
- Menu name "Agent", Indonesian labels.
- Only the shipped match fields in the list, plus a typed one.

## Left to the builder

Layout details, wording of error messages, how the history viewer looks.
