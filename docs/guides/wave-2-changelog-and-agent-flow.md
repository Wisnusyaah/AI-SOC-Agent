# Ringkasan Perubahan Wave 2 & Alur Kerja Agent Saat Ini

Dokumen ini merangkum seluruh perubahan pada **Wave 2** (branch `wave2-cti-triage` / `main` setelah merge UI Redesign `6587161`) serta menjelaskan **alur kerja AI-SOC-Agent (SamiGPT)** saat ini secara end-to-end.

---

## 1. Daftar Commit Wave 2

| Commit | Ringkasan | Fokus Utama |
|---|---|---|
| `f461e9a` | `feat(triage,cti): upgrade triage brain/skills and integrate Vareon CTI with diagnostics UI` | Kalibrasi otak & skill triage (Tahap 1), integrasi dasar Vareon CTI on-prem, migrasi DB `cti_lookups`, 7 MCP tools awal, dan redesign **Settings → Integrations** dengan Live Diagnostics + Quick Lookup. |
| `0bb65ec` | `feat(triage,cti,ui): add command decoder, fleet context, Intel & CTI UI, and 3 Vareon MCP tools` | Enrichment v2 (Command Decoder, Smart NGSIEM Distillation, Fleet Blast Radius), upgrade UI tab **`Intel & CTI`**, pembedaan status `allowlisted` di Vareon, format `<cti_data>` ringkas, dan +3 Vareon MCP tools (total 10). |
| `9631e54` | `feat(cti,triage,ui): add contextual Vareon entity, article, CVE, and watchlist enrichment` | Contextual Vareon CTI otomatis (Artifact → Entity & Related Articles, Auto CVE Exposure + PIR Crossref, Watchlist TA Match, chaining Entity ↔ CVE ↔ Article) + card **Vareon Contextual Intelligence** di UI. |
| Wave 2 Polish | `feat(triage,reports,ui): persist decoded/fleet context, enrich reports/chat, and harden quote & artifact filters` | Konteks CTI Vareon di Alert Reports/PDF, persist & tampilkan `decoded` + `fleet` di tab **Alert** (`0015_finding_context`), konteks Vareon otomatis di tombol **Investigate** & Sessions Chat, Quick Lookup **Entity/Articles** + `Allowlisted`, fix nested quote (`same_hash.unique_hosts` & `same_hash unique_hosts`), serta filter noise `u0000` & aplikasi umum (`WinRAR`, `SpotifyLauncher`, browser). |

---

## 2. Rincian Perubahan Wave 2 per Area

### A. Upgrade Otak Triage, Skills, & Scoring
- **Sensor Test Skill baru** (`agent/skills/15-sensor-test.md`): alert testing bawaan Falcon (`Demo*Pattern`, `TestTrigger*`, `crowdstrike_test_*`, `falcon_detection_test*`, `EICAR`) sekarang diklasifikasikan sebagai `false_positive` (bukan lagi *benign*), dan agent dilarang menyarankan exclusion untuk pattern testing.
- **Kalibrasi Skill & Persona** (`agent/skills/20-ml-file.md`, `agent/skills/default.md`, `agent/soul.md`):
  - Kalibrasi deteksi ML file dengan Vareon/VT dan perbaikan cek reputasi writer vs file yang diekstrak.
  - Pengetatan cek `dampak` agar tidak mengarang dampak hanya dari nama rule.
  - Perampingan `soul.md` dan pengetatan `_LOCKED_RULES` di `src/triage/prompt.py` untuk semua blok data untrusted (`<decoded_artifacts>`, `<fleet_context>`, `<cti_data>`).
- **Perbaikan Verifikasi Quote** (`src/triage/scoring.py`, `src/triage/intel.py`): mendukung bentuk kutipan `Source: summary` untuk intel/CTI hit serta nested leaf path baik bertitik (`same_hash.unique_hosts: 1`) maupun berspasi (`same_hash unique_hosts: 1`), sambil tetap memblokir kutipan lintas-field serta `not_found`, `clean`, dan `allowlisted` agar tidak bisa dipakai sebagai bukti otorisasi.

### B. Pre-LLM Deterministic Enrichment v2
- **Command Decoder** (`src/triage/decoder.py`): secara deterministik mendekode PowerShell `-enc`/`-EncodedCommand` (UTF-16LE & UTF-8), Base64 pipe/`FromBase64String`, dan payload URL-encoded dari `cmdline`/NGSIEM, lalu mengirim IOC tersembunyi di dalamnya ke Vareon CTI.
- **Smart NGSIEM Prioritization & Distillation** (`src/triage/ngsiem.py`): menyusun prioritas event telemetry paling krusial (proses, eksekusi file, koneksi eksternal, DNS, karantina) dan membuat ringkasan terstruktur (`distilled_telemetry`) sebelum dimasukkan ke prompt agar event penting tidak terpotong batas karakter.
- **Blind-Safe Fleet Blast Radius** (`src/triage/fleet.py`, `src/triage/worker.py`): menghitung sebaran lokal di database (`same_hash` 7 hari, `same_rule` 7 hari, burst alert 2 jam di host yang sama, dan label cakupan `isolated_to_this_host` / `limited_few_hosts` / `widespread_across_fleet`) tanpa pernah membaca `status`/`resolution` analis.

### C. Integrasi Vareon Intelligence (On-Prem CTI) & Contextual Intelligence
- **Client & Cache Lokal** (`src/integrations/intel/vareon.py`, `src/integrations/intel/service.py`, `src/db/models.py`, `src/db/migrations/versions/0014_vareon_cti.py`):
  - Koneksi read-only memakai PAT `vrp_...`, header `X-Client-ID`, dukungan TLS self-signed (`verify_ssl=False`), tolak redirect (`allow_redirects=False`), circuit breaker bila server on-prem tidak terjangkau (mis. di luar WiFi kantor), dan cache lokal di tabel `cti_lookups`.
- **Tier-1 Hash + Multi-IOC + D3FEND** (`src/triage/intel.py`):
  - Vareon dicek sebagai sumber **Tier 1** sebelum VirusTotal (Tier 2).
  - Multi-IOC otomatis dari alert, `quarantined_files`, `cmdline`, decoded payloads, dan telemetry NGSIEM (IP publik, domain eksternal, URL + host-nya, MD5, SHA1/SHA256) dengan filter ketat agar IP privat/RFC1918 dan hostname lokal tidak pernah keluar.
  - Status `state == "allowlisted"` dibedakan menjadi `status="clean"` (bukan `revoked`/`not_found`), sementara IOC `not_found` dikelompokkan 1 baris ringkas di `<cti_data>`.
  - Lookup otomatis countermeasures **MITRE D3FEND** (`GET /api/mitre/d3fend/{technique_id}`).
- **Contextual Vareon CTI (Entity, Artikel, CVE, Watchlist, & Chaining)**:
  - **Artifact → Entity & Articles**: `artifacts_from_context()` mengekstrak nama artefak/tool non-generik (mis. `artex`, `chisel`, `rclone`) dengan filter unicode-escape (`u0000`) serta stoplist binary OS, sensor-test, archiver (`WinRAR`/`rar`/`unrar`), browser, dan app desktop umum (`SpotifyLauncher`, dll.) → cek `/api/entities/resolve`, `/api/entities`, `/api/articles`, dan `/api/entities/{id}/stories`.
  - **Auto CVE Exposure & PIR Crossref**: `cves_from_context()` mengekstrak `CVE-YYYY-NNNNN` dari alert/cmdline/decoded/NGSIEM **plus** chaining otomatis dari `/api/entities/{id}/cves` dan field `cves[]` di artikel → cek `/api/cve-db/{cve}` + `/api/crossref/cve/{cve}` (CVSS, CISA KEV, EPSS, status *in client techstack*, PIR) + fallback `GET /api/articles?search=<CVE-ID>` bila crossref kosong artikel.
  - **Watchlist Threat Actor Priority Match**: mencocokkan Threat Actor dari hash/IOC/entity/artikel/CVE terhadap `/api/ta/watchlist-names` (`X-Client-ID`, cache 1 jam).

### D. 10 Read-Only Vareon MCP Tools (Khusus Sessions Chat)
Terdaftar di `src/orchestrator/tools_cti.py`, `src/mcp/mcp_server.py`, `src/mcp/factory.py`, dan **sengaja diblokir dari `TRIAGE_TOOLS`** agar auto-triage tetap deterministik dan aman dari prompt injection:
1. `vareon_lookup_ioc` — detail IOC + TA links
2. `vareon_search_entities` — cari Threat Actor, Malware, Tool, Campaign, CVE
3. `vareon_get_entity_profile` — profil lengkap entitas + ATT&CK + indikator
4. `vareon_get_hunt_pack` — paket hunting (ATT&CK, Sigma, Splunk SPL, IOC aktif)
5. `vareon_lookup_cve` — CVE DB mirror + fallback live lookup
6. `vareon_get_d3fend` — countermeasures MITRE D3FEND
7. `vareon_search_articles` — cari artikel CTI Newsroom
8. `vareon_ransomware_victims` — cek korban leak site ransomware
9. `vareon_threat_briefing` — early warning spikes (z-score) + campaign clusters terbaru
10. `vareon_crossref` — korelasi CVE / Threat Actor terhadap PIR & artikel internal

### E. UI/UX, Sessions Chat, & Incident Reports
- **Settings → Integrations Redesign** (`settings_integrations.html`, `integrations_settings.js`, `integrations.css`, `routes/integrations.py`): dashboard status integrasi, 2-column Threat Intel / Vareon Control Panel, **Live Health & Diagnostics** (`POST /api/integrations/intel/vareon/check`), dan **Quick Vareon Lookup** (`POST /api/integrations/intel/vareon/lookup`) yang mendukung IOC, CVE, D3FEND, **Entity/Articles** (`artex`, `APT28`), serta badge status `Allowlisted`.
- **Detection Detail — Tab `Intel & CTI` & `Alert`** (`detection_detail.js`, `detections.css`, migrasi `0015_finding_context`):
  - Indikator titik merah di tab saat ada hit/watchlist/KEV.
  - **Watchlist Match Banner** + **Overview Strip**.
  - Panel **Vareon Contextual Intelligence** (CVE Exposure & PIR, Matched Entities, Related CTI Articles dengan link `https://` aman, dan state bersih bila 0 match).
  - Panel **Vareon CTI (multi-IOC & D3FEND)** dengan status pill semantik, chip TA/tag/provider, collapsible `Not found`, dan strip D3FEND.
  - Panel **Intel hash** dengan alignment source/pill/summary + metadata Vareon inline jika hash hit.
  - Panel **IOCs in this alert** dengan tombol copy per-IOC & `Copy all IOCs`.
  - Di tab **Alert**: panel **Decoded command payloads** dan **Fleet prevalence (7d)** tersimpan di `findings` (`decoded`, `fleet`) dan tampil langsung ke analis.
- **Sessions Chat & Tombol `Investigate`** (`app.js`, `agent_executor.py`): klik **Investigate** otomatis menyertakan Watchlist TA, Vareon IOC hits, CVE, Entity, dan status decoded payload ke prompt investigasi, plus default read-only SOC system prompt untuk Sessions Chat.
- **Incident Reports** (`src/reports/document.py`, `src/reports/narrative.py`): tabel CTI IOC positif **dan** tabel **Konteks CTI Vareon** (Watchlist TA, CVE KEV/Techstack/PIR, Entitas CTI, Artikel CTI, & MITRE D3FEND) otomatis masuk ke draf laporan & ekspor PDF.

---

## 3. Alur Kerja Agent Saat Ini (End-to-End)

Saat ini AI-SOC-Agent berjalan dalam **dua jalur terpisah** yang sama-sama **100% read-only**:

### Jalur A — Auto-Triage Pipeline (`TriageRunner`)

```text
[1] Falcon Detection masuk ke Queue (DB)
          │
          ▼
[2] Guarded Prefetch (Blind & Redacted via Redactor + GuardedToolClient)
    ├─ get_detection_details (hapus status/resolution analis, masking email)
    └─ get_endpoint_summary  (ringkasan host/device)
          │
          ▼
[3] NGSIEM Telemetry Search (CQL Planning + Validasi Ketat + Fallback)
    ├─ LLM Query Planner menyusun CQL terbatas (wajib aid="<endpoint_id>", window waktu aman)
    ├─ Backend validasi & jalankan search_ngsiem (fallback ke endpoint-only jika 0 event)
    └─ prioritize_ngsiem_events() + distill_ngsiem_events() -> <ngsiem_data>
          │
          ▼
[4] Pre-LLM Deterministic Enrichment (Kode Python murni — LLM TIDAK punya tool ke luar)
    ├─ select_skill()       : pilih 1 skill terbaik (mis. 15-sensor-test, 20-ml-file, default)
    ├─ decode_commands()    : decode PowerShell -enc / Base64 / URL -> <decoded_artifacts>
    ├─ fleet_blast_radius() : cek sebaran hash/rule 7 hari & burst 2 jam di DB -> <fleet_context>
    └─ enrich()             :
        ├─ Tier 1 Hash Lookup : Vareon + MalwareBazaar + ThreatFox (parallel, cached)
        ├─ Tier 2 Hash Lookup : VirusTotal (hanya jika Tier 1 belum menemukan hit) -> <intel_data>
        └─ Vareon Multi-IOC & Contextual CTI (cached di cti_lookups, circuit-breaker aman):
            ├─ Multi-IOC (IP publik, domain, URL, MD5, SHA256 tambahan & hasil decode)
            ├─ Artifact -> Entity (/api/entities/resolve) + Articles (/api/articles)
            ├─ Entity/Article -> Linked CVEs (/api/entities/{id}/cves)
            ├─ CVE -> Detail + Crossref PIR (/api/cve-db + /api/crossref/cve) + Fallback Articles
            ├─ Threat Actors -> Watchlist Match (/api/ta/watchlist-names)
            └─ ATT&CK Technique -> MITRE D3FEND (/api/mitre/d3fend)
            ──► semua dirangkum ke <cti_data>
          │
          ▼
[5] LLM Analysis & Tool Loop (Terbatas pada TRIAGE_TOOLS saja)
    ├─ System Prompt: _LOCKED_RULES (fixed) + soul.md + Skill checks + Format JSON
    ├─ User Prompt  : <alert_data> + <alert_detail> + <host_summary> + <decoded_artifacts>
    │                 + <fleet_context> + <ngsiem_data> + <intel_data> + <cti_data>
    ├─ Model boleh memanggil read-only Falcon tools (mis. list_detections host yang sama)
    └─ Semua tool Vareon CTI diblokir di GuardedToolClient (anti prompt-injection exfiltration)
          │
          ▼
[6] Verdict Parsing & Auto-Repair
    └─ parse_verdict() memvalidasi struktur JSON (verdict, summary, assessment, checks, recommendations).
       Jika format rusak, runner melakukan 1x repair call otomatis.
          │
          ▼
[7] Quote Verification & Deterministic Confidence Scoring (scoring.py)
    ├─ Setiap check dengan status "answered" diverifikasi kutipannya terhadap data asli (`seen`)
    ├─ Hanya hash/IOC hit positif (status="found") yang boleh dikutip sebagai bukti intel
    ├─ Contextual CTI (artikel/entity/CVE/allowlist/not_found) TIDAK bisa memalsukan bukti eksekusi/otorisasi
    └─ Confidence % dihitung murni dari jumlah check yang terverifikasi (bukan klaim model)
          │
          ▼
[8] Simpan Finding ke DB & Tampilkan di UI
    ├─ Halaman Detections (tab Checks, Alert, NGSIEM, Intel & CTI, Agent trace)
    └─ Siap diekspor ke Alert Report (PDF/HTML) atau di-escalate ke Sessions Chat ("Investigate")
```

### Jalur B — Interactive Sessions Chat (Investigasi Manual Analis)

```text
Analis di menu Sessions (atau klik "Investigate" dari sebuah Detection)
          │
          ▼
LLM Orchestrator + MCP Server (SamiGPTMCPServer)
    ├─ Falcon EDR Read Tools (5):
    │   list_detections, get_detection_details, list_endpoints,
    │   get_endpoint_summary, search_ngsiem
    └─ Vareon CTI Read Tools (10):
        vareon_lookup_ioc, vareon_search_entities, vareon_get_entity_profile,
        vareon_get_hunt_pack, vareon_lookup_cve, vareon_get_d3fend,
        vareon_search_articles, vareon_ransomware_victims,
        vareon_threat_briefing, vareon_crossref
          │
          ▼
Investigasi bebas (morning briefing, cek korban ransomware, tarik Sigma/SPL hunt pack,
korelasi CVE ke PIR, atau deep-dive alert tertentu) — tetap 100% read-only.
```

---

## 4. Batasan Keamanan & Integritas yang Dijaga

1. **Strictly Read-Only:** Agent tidak bisa isolate host, kill process, mengubah status alert di Falcon, atau menulis data ke Vareon (PAT `vrp_...` mode read-only).
2. **Blind Triage:** Selama auto-triage, `status` dan `resolution` analis di Falcon disembunyikan (`Redactor`) agar agent memberi *second opinion* independen.
3. **Anti Data-Leak & Prompt Injection:**
   - IP privat/RFC1918, domain lokal, dan hostname endpoint tidak pernah dikirim ke CTI lookup.
   - Semua enrichment CTI dijalankan kode Python deterministik **sebelum** LLM berjalan; LLM tidak punya akses memanggil tool Vareon selama auto-triage.
   - Artikel, entitas, CVE, dan watchlist Vareon dibatasi sebagai konteks *threat landscape*, bukan bukti kejadian di endpoint.
4. **Resilient saat Offline:** Jika Vareon on-prem tidak terjangkau (mis. di luar jaringan kantor), circuit breaker langsung memotong panggilan berikutnya tanpa memperlambat atau menggagalkan proses triage.
