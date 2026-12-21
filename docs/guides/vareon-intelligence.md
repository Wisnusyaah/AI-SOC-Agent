# Panduan Vareon Intelligence & Referensi API (v0.8.22)

Dokumen ini merangkum arsitektur, cara kerja, autentikasi, batasan jaringan, serta daftar endpoint API **Vareon Intelligence (v0.8.22)** yang dapat dipakai untuk pembacaan data CTI (*read-only*), investigasi SOC, dan integrasi dengan **AI-SOC-Agent**.

---

## 1. Apa Itu Vareon Intelligence?

**Vareon Intelligence** adalah platform *Cyber Threat Intelligence (CTI)* in-house yang berjalan on-premise (di jaringan internal kantor). Sistem ini mengumpulkan berita dan sinyal ancaman dari **~100 scraper** (RSS, website berita keamanan, API, X/Twitter, GitHub, katalog CVE/CISA KEV/Exploit-DB), memperkayanya menggunakan pipeline **NLP + LLM**, lalu menyajikannya melalui Web UI, REST API, TAXII 2.1, serta notifikasi Telegram & email Microsoft Graph.

### Alur Data Singkat

```text
Celery Beat (cron)
  -> Scrape Workers (~100 scraper: RSS, API, Browser/Playwright, X/Twitter, GitHub)
  -> Dedup (scraper_seen)
  -> Direct Sinks (Ransomware, CVE, PoC, IOC feed, Tweets) atau Enrich Queue
  -> NLP + LLM Worker (story grouping, relevance gate, summary, IOC extraction,
     Threat Actor/Malware/Country/Industry tagging, MITRE ATT&CK TTP, Admiralty score)
  -> PostgreSQL (+ Redis untuk antrean/rate-limit/cache)
  -> FastAPI (cti-api) <-> Next.js Web UI / REST API / TAXII 2.1 <-> Nginx (HTTPS TLS)
```

### Modul Utama di Vareon

- **Dashboard & Exec View**: Ringkasan ancaman harian/90 hari, peta sinyal APAC, *trending* aktor/malware/CVE, dan Executive Brief harian.
- **Newsroom**: Artikel CTI terkurasi dengan skor kepercayaan **Admiralty** (`A1`–`F6`), *priority score*, story grouping, TTP, dan IOC terkait.
- **Intelligence**: Database **IOC** (IP, domain, URL, SHA256, SHA1, MD5, email) beserta reputasi pihak ketiga (VirusTotal, OTX, dll.), **Entities & Knowledge Graph** (Threat Actor, Malware, Tool, ATT&CK Technique, CVE, Campaign, Sector, Location), **Hunting Packs** (Sigma, Splunk SPL, TTP, IOC), **MITRE ATT&CK Heatmap & D3FEND**, **Early Warning (Spikes)**, **Campaign Clusters**, **Risk Matrix**, **PIR**, **RFI**, dan **Source Reliability**.
- **CVE Tracker & CVE DB**: Pemantauan CVE berdasarkan techstack internal (termasuk CISA KEV, EPSS, Exploit-DB, risk score 0–100, ticketing) serta mirror CVE global (`cve_db`) dan kerentanan dependensi paket (`pkgvuln`).
- **Ransomware & X Intel**: Daftar korban ransomware dari leak site dan feed pantauan akun X/Twitter keamanan siber.
- **Recap & Newsletter**: Rekap mingguan/harian (termasuk scorecard forecast) dan draft buletin ancaman.
- **STIX 2.1 & TAXII 2.1**: Ekspor bundle STIX dan server TAXII read-only untuk konsumsi SIEM/TIP.

---

## 2. Autentikasi, Routing Nginx, & Hal Penting

### A. Perbandingan 3 Jenis Token di Vareon v0.8.22

| Jenis Token | Prefix | Cara Mendapatkan | Endpoint yang Bisa Diakses | Cara Kirim Header | Catatan Penting |
|---|---|---|---|---|---|
| **Personal Access Token (PAT)** | `vrp_...` | Buat sendiri di UI: menu Avatar → **Personal access tokens** (`/account/tokens`) | Seluruh REST API `/api/*` sesuai role & permission akun pembuatnya | `Authorization: Bearer vrp_...` (+ opsional `X-Client-ID: default`) | Mode `read` hanya boleh `GET`/`HEAD`. Masa berlaku 1–365 hari (default 90), maks. 20 aktif per user. Dicek live ke Postgres (perubahan role langsung berlaku). |
| **Machine API Token** | `vrn_...` | Dibuat Admin di **Admin → API tokens** | **Hanya** `/api/v2/*` dan `/taxii2/*` | `Authorization: Bearer vrn_...` atau `Basic base64(user:vrn_...)` | Punya scope eksplisit (`indicators:read`, `intel:read`, `hunt:read`) dan batas `max_tlp`. **Tidak bisa** dipakai di `/api/iocs`, `/api/articles`, dll. |
| **JWT Sesi Login** | `eyJ...` | Login web (`POST /api/auth/login`) | `/api/*` termasuk manajemen PAT & akun sendiri | `Authorization: Bearer eyJ...` | Masa berlaku pendek, butuh login ulang/refresh; untuk automasi & integrasi gunakan `vrp_...` atau `vrn_...`. |

### B. Routing Nginx & Jebakan Umum (*Gotchas*)

1. **Jangan tes PAT `vrp_...` dengan `GET /api/auth/me`**:
   Di Nginx v0.8.22, `/api/` diteruskan ke `cti-api`, **kecuali** `/api/proxy/` dan `/api/auth/(login|logout|me)` yang tetap ke Next.js `web`. Memanggil `/api/auth/me` pakai PAT akan selalu dibalas `401` oleh Next.js. Untuk tes koneksi PAT, gunakan `GET /api/iocs?page_size=1` atau `GET /api/articles?page_size=1`.
2. **PAT mode `read` ditolak (`403`) pada semua method selain `GET`/`HEAD`**:
   Walaupun ada endpoint `POST` yang sifatnya membaca/lookup (misalnya `POST /api/cve/cisa-lookup`), PAT `read` tetap akan menerima `403 Read-only token`.
3. **PAT tidak bisa mengelola akun/token**:
   Endpoint `/api/auth/tokens`, ganti password, dan logout menolak PAT (`403 Not allowed with a personal access token`). Jika password user diganti/direset, semua PAT user tersebut otomatis dicabut.
4. **Lookup IOC bertipe `url`**:
   Hindari memasukkan URL penuh (`https://...`) langsung ke path `/api/iocs/url/{value}` karena Nginx (`merge_slashes on`) dapat meringkas `https://` menjadi `https:/`. Gunakan `GET /api/iocs?ioc_type=url&search=<url>` lalu cocokkan nilai persisnya.
5. **Sertifikat TLS Self-Signed & WiFi Kantor**:
   Server on-prem memakai sertifikat TLS self-signed dan hanya dapat dijangkau dari jaringan kantor. Saat memakai `curl` gunakan `-k`, di Postman matikan *SSL certificate verification*, dan di AI-SOC-Agent biarkan **Verify TLS** tidak dicentang.
6. **Multi-Tenant (`X-Client-ID`)**:
   Untuk endpoint yang bersifat per-client (CVE Tracker, Techstack, PIR, RFI, Entity watch, Dashboard exposure), kirim header `X-Client-ID: default` (atau ID tenant yang diizinkan di akun kamu).
7. **Swagger UI Interaktif**:
   Buka `https://<host-vareon>/api-docs` di browser, klik **Authorize**, lalu masukkan `vrp_...` untuk mencoba endpoint langsung dari dokumentasi live.

### C. Hak Akses Bawaan Role `analyst`

Role sistem `analyst` secara default sudah memiliki permission berikut (cukup untuk membaca hampir seluruh data CTI):
`view_news`, `export_data`, `view_intel`, `view_ta`, `view_ioc`, `view_cve`, `view_tweets`, `view_stix`, `view_ops`, `view_newsletter`, `wisemap_access`, plus izin kurasi (`manage_entities`, `manage_ioc`, `manage_cve`, `manage_rfi`, `manage_pir`).

---

## 3. Daftar API Read-Only untuk PAT (`vrp_...`)

Semua endpoint di bawah ini menggunakan method **`GET`** sehingga **100% kompatibel dengan PAT `vrp_...` mode `read`**.

### A. IOC & Reputasi Indikator (`/api/iocs`) — Permission: `view_ioc`

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/iocs` | `ioc_type` (`ip`, `domain`, `url`, `sha256`, `sha1`, `md5`, `email`), `search` (otomatis refang `evil[.]com`), `state` (`active`, `expired`, `revoked`, `allowlisted`), `actionability`, `include_suppressed`, `sort_by`, `page`, `page_size` (maks 200) | Cari & daftar IOC di database Vareon. **Disarankan** untuk lookup IOC bertipe `url`. |
| `GET /api/iocs/{ioc_type}/{value}` | `ioc_type`, `value` | Detail lengkap 1 IOC: `confidence_score`, `actionability_label`, `recommended_action`, `state`, `tlp`/`pap`, `tags`, `threat_actors`, hasil **enrichment** provider (VirusTotal, OTX, dll.), dan daftar `sources` (artikel asal). Return `404` JSON jika tidak ada. |
| `GET /api/iocs/ta-links/{ioc_type}/{value}` | `ioc_type`, `value` | Keterkaitan sebuah IOC dengan Threat Actor dan artikel pendukungnya. |
| `GET /api/iocs/stats` | - | Statistik agregat database IOC (jumlah per tipe, state, actionability, dll.). |
| `GET /api/iocs/allowlist` | - | Daftar domain/IP yang masuk infrastruktur allowlist (suppressed). |
| `GET /api/iocs/fp-analytics` | `force` (bool) | Analitik false-positive IOC per sumber feed. |
| `GET /api/iocs/export` | Sama dengan `GET /api/iocs` | Ekspor IOC ke CSV (maks 50.000 baris; butuh `export_data`). |

---

### B. Entities, Threat Actors & Knowledge Graph (`/api/entities`, `/api/ta`) — Permission: `view_ta`

Tipe entitas valid: `intrusion-set`, `malware`, `tool`, `attack-pattern`, `vulnerability`, `campaign`, `identity`, `location`.

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/entities` | `q`, `type` (bisa dipisah koma), `identity_class`, `watched`, `include_suppressed`, `sort` (`name` \| `mentions`), `cursor`, `limit` (maks 200) | Cari entitas (Threat Actor, Malware, Tool, TTP, CVE, Campaign, Sector, Negara). |
| `GET /api/entities/resolve` | `type` (wajib), `name` (wajib) | Resolve nama/alias/external_id (mis. `Fancy Bear` atau `T1059.001`) ke entitas kanonik (otomatis mengikuti hasil merge). |
| `GET /api/entities/{entity_id}` | `entity_id` | Profil lengkap entitas: deskripsi, alias, ringkasan profil AI (jika sudah dibuat), status watch, jumlah sebutan. |
| `GET /api/entities/{entity_id}/relationships` | `entity_id` | Graf relasi entitas (mis. aktor *uses* malware/tool/TTP, *targets* sektor/negara). |
| `GET /api/entities/{entity_id}/attack` | `entity_id` | Daftar teknik MITRE ATT&CK yang dikaitkan dengan entitas tersebut. |
| `GET /api/entities/{entity_id}/indicators` | `limit`, `offset` | Daftar IOC yang terhubung ke entitas (Threat Actor/Malware/Campaign). |
| `GET /api/entities/{entity_id}/cves` | `limit`, `offset` | Daftar CVE yang dieksploitasi/terkait dengan entitas. |
| `GET /api/entities/{entity_id}/stories` | `limit`, `offset` | Berita/story terkait entitas. |
| `GET /api/entities/{entity_id}/timeline` | `months` (3–60, default 24) | Tren aktivitas bulanan entitas. |
| `GET /api/ta/stats` | - | Statistik Threat Actor global. |
| `GET /api/ta/watchlist-names` | Header `X-Client-ID` | Daftar nama Threat Actor di watchlist client. |
| `GET /api/ta/watchlist/navigator-layer` | Header `X-Client-ID` | Layer JSON MITRE ATT&CK Navigator gabungan dari Threat Actor di watchlist. |

---

### C. Hunting Packs (`/api/hunt-packs`) — Permission: `view_ioc`

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/hunt-packs/{anchor_type}/{anchor_id}` | `anchor_type` (`entity` \| `story`), `anchor_id`, `days` (1–365, default 90), `include` (`inferred`, `llm`), `sigma_per_technique` (default 5), `format` (`json` \| `zip`) | Paket threat hunting lengkap untuk sebuah Entitas (mis. APT/Malware) atau Story: berisi **teknik ATT&CK, rule Sigma, query Splunk SPL, dan IOC aktif**. Bisa diunduh sebagai JSON atau ZIP. |
| `GET /api/hunt-packs/{anchor_type}/{anchor_id}/hypothesis` | `anchor_type`, `anchor_id` | Membaca hipotesis hunting yang sudah pernah digenerate untuk anchor tersebut. |

---

### D. MITRE ATT&CK & D3FEND Countermeasures (`/api/mitre`, `/api/attack`) — Permission: `view_intel`

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/mitre/d3fend/{technique_id}` | `technique_id` (mis. `T1059.001`) | Mengambil daftar defensive countermeasures **MITRE D3FEND** yang memitigasi teknik ATT&CK tertentu. Sangat berguna untuk rekomendasi mitigasi SOC. |
| `GET /api/mitre/heatmap` | `view` (`ta` \| `industry`), `days` (7–365), `top_rows`, `top_ttps`, `ttp_source` (`explicit`, `keyword`, `llm`) | Data heatmap TTP vs Threat Actor atau vs Industri. |
| `GET /api/mitre/articles` | `ttp_id`, `row`, `view`, `days`, `page`, `page_size` | Daftar artikel pendukung untuk satu sel di heatmap MITRE. |
| `GET /api/mitre/navigator-layer` | `view`, `days`, `top_rows`, `top_ttps`, `ttp_source` | Output JSON layer ATT&CK Navigator dari heatmap. |
| `GET /api/mitre/navigator-export` | Sama seperti di atas | Unduh file JSON layer ATT&CK Navigator (`Content-Disposition: attachment`). |
| `GET /api/attack/status` | - | Status sinkronisasi katalog MITRE ATT&CK (Enterprise/Mobile/ICS). |
| `GET /api/attack/navigator-layer` | `domain`, `tactic`, `search`, `is_subtechnique`, `group_id` | Layer ATT&CK Navigator berbasis katalog resmi ATT&CK. |

---

### E. Artikel, Newsroom & Dashboard (`/api/articles`, `/api/dashboard/*`) — Permission: `view_news`

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/articles` | `search`, `threat_actor`, `ttp`, `industry`, `country`, `victim_country`, `actor_country`, `source`, `news_type`, `reliability_grade` (`A`–`F`), `confirmed_only`, `story_id`, `posted_on_start`, `posted_on_end`, `sort` (`recent` \| `priority`), `dedup`, `page`, `page_size` (maks 100) | Cari & filter artikel CTI terkurasi (termasuk ringkasan, skor Admiralty, TTP, malware, negara korban/aktor, entitas). |
| `GET /api/articles/{article_id}` | `article_id` | Detail lengkap 1 artikel CTI. |
| `GET /api/articles/{article_id}/iocs` | `article_id` | Daftar IOC yang diekstrak dari artikel beserta label reputasinya. |
| `GET /api/articles/{article_id}/inferred-ttps` | `article_id` | Daftar TTP yang diinferensi dari entitas/konteks artikel. |
| `GET /api/articles/dedup-groups` | `days` (1–30), `threshold` (0.5–0.99), `limit` | Pengelompokan artikel duplikat/serupa. |
| `GET /api/filters` | - | Opsi nilai filter yang tersedia (daftar sumber, industri, negara, tipe berita). |
| `GET /api/dashboard` | `days`, `posted_on_start`, `posted_on_end`, `incident_only` | Statistik utama dashboard artikel & tren periode pembanding. |
| `GET /api/dashboard/map` | `days`, `X-Client-ID` | Peta sinyal ancaman per negara (termasuk fokus APAC). |
| `GET /api/dashboard/attention` | `days`, `incident_only`, `X-Client-ID` | Item prioritas yang butuh perhatian ("Needs action" & lead story). |
| `GET /api/dashboard/trending` | `days`, `kinds` (`actor`, `ttp`, dll.) | Aktor, TTP, malware, dan CVE yang sedang trending. |
| `GET /api/dashboard/ransomware` | `days` | Ringkasan aktivitas ransomware di dashboard. |
| `GET /api/dashboard/cve-exposure` | `days`, `limit` (1–10), `X-Client-ID` | Ringkasan eksposur CVE pada aset yang dimonitor client. |

---

### F. CVE Tracker, CVE DB Mirror, Techstack & Package Vuln (`/api/cve`, `/api/cve-db`, `/api/techstack`, `/api/pkgvuln`) — Permission: `view_cve`

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/cve-db/{cve_id}` | `cve_id` (mis. `CVE-2024-3400`), `X-Client-ID` | **Lookup cepat** CVE di mirror lokal Vareon (CVSS, vector, summary, solusi, produk terdampak, status apakah produk dimonitor client). Tidak kena rate-limit eksternal. |
| `GET /api/cve-db` | `q`, `vendor`, `family`, `severity`, `date_start`, `date_end`, `page`, `page_size` | Pencarian di seluruh mirror CVE DB lokal. |
| `GET /api/cve-db/meta` | - | Total CVE di mirror dan waktu sinkronisasi terakhir. |
| `GET /api/cve/lookup/{cve_id}` | `cve_id`, `X-Client-ID` | **Live lookup paralel** CVE ke Mirror + NVD + CIRCL + Exploit-DB + EPSS (di-cache 6 jam, rate-limit **10 req/menit per user**, read-only). |
| `GET /api/cve` | `search`, `tech`, `severity`, `sort_by` (`published` \| `detected` \| `risk` \| `epss` \| `severity` \| `tech`), `sort_dir`, `ack_filter` (`acked` \| `unacked`), `include_fp`, `fp_only`, `date_start`, `date_end`, `page`, `page_size` | Daftar CVE yang relevan dengan techstack client (lengkap dengan `risk_score`, status CISA KEV, EPSS, PoC, dan artikel terkait). |
| `GET /api/cve/stats` | Sama dengan filter `GET /api/cve` | Statistik CVE Tracker client. |
| `GET /api/cve/dashboard` | `year`, `X-Client-ID` | Metrik MTTD / MTTA / MTTR penanganan CVE per tahun. |
| `GET /api/cve/freshness` | `new_since`, `X-Client-ID` | Kapan terakhir CVE dicek/disinkronkan. |
| `GET /api/cve/tech-list` | `X-Client-ID` | Daftar nama teknologi aktif di CVE Tracker. |
| `GET /api/cve/tickets` | `search`, `status`, `include_fp`, `X-Client-ID` | Daftar ticket remediasi CVE client. |
| `GET /api/cve/{cve_id}/ticket` | `cve_id`, `X-Client-ID` | Detail ticket untuk satu CVE (`{}` jika belum ada ticket). |
| `GET /api/cve/ack-statuses` | `X-Client-ID` | Peta status acknowledgement CVE client. |
| `GET /api/cve/export` & `/tickets/export` | Filter CVE/ticket | Ekspor Excel `.xlsx` (butuh `export_data`). |
| `GET /api/techstack` & `/coverage` | `search`, `active`, `X-Client-ID` | Daftar teknologi/aset yang dimonitor client dan statistik coverage. |

---

### G. Analitik Intelijen, Spikes, Campaigns & Cross-Reference — Permission: `view_intel`

| Endpoint | Parameter Penting | Kegunaan |
|---|---|---|
| `GET /api/spikes` | `lookback_days` (14–90), `z_threshold` (1.5–4.0) | **Early Warning**: mendeteksi lonjakan anomali (z-score) sebutan Threat Actor/entitas beserta seri hariannya. |
| `GET /api/clusters/recent` | `days` (1–90), `min_size` (2–50), `X-Client-ID` | **Campaign Clusters**: mengelompokkan artikel terbaru menjadi kampanye ancaman + keterkaitan antar kampanye. |
| `GET /api/clusters` | `days` (7–90), `threshold` (0.2–0.7), `exclude_low_reliability` | Cluster artikel berbasis TF-IDF cosine similarity. |
| `GET /api/clusters/evolution` & `/{cluster_id}/trends` | `days` / `cluster_id` | Evolusi dan tren waktu sebuah campaign cluster. |
| `GET /api/intelligence/risk-matrix` | `days`, `compare_days` | Matriks risiko sektor/ancaman (skala LOW 0–39, MED 40–69, HIGH 70–100). |
| `GET /api/intelligence/geopolitical` | `days` (7–90) | Ringkasan korelasi geopolitik dari kampanye ancaman aktif. |
| `GET /api/crossref/cve/{cve_id}` | `cve_id`, `X-Client-ID` | Korelasi silang sebuah CVE dengan artikel, Threat Actor, dan PIR client. |
| `GET /api/crossref/ta/{actor_name}` | `actor_name`, `X-Client-ID` | Korelasi silang sebuah Threat Actor dengan CVE, PIR, dan artikel. |
| `GET /api/crossref/pir/{pir_id}` | `pir_id`, `X-Client-ID` | Korelasi silang sebuah PIR dengan entitas, CVE, dan artikel. |
| `GET /api/sr/entries` & `/entries/export` | `search`, `grade`, `origin` (`default` \| `analyst`) | Rating **Source Reliability** (kode Admiralty per sumber feed). |

---

### H. Ransomware Victims & X/Twitter Intel

| Endpoint | Parameter Penting | Permission | Kegunaan |
|---|---|---|---|
| `GET /api/ransomware/victims` | `group`, `country`, `industry`, `date_start`, `date_end`, `page`, `page_size` | `view_intel` | Daftar korban ransomware dari leak site (grup, nama korban, domain, negara, industri, tanggal). |
| `GET /api/ransomware/victims/filters` | - | `view_intel` | Pilihan filter grup/negara/industri korban ransomware. |
| `GET /api/ransomware/related-articles` | `page`, `page_size` | `view_intel` | Artikel berita yang terkait aktivitas ransomware. |
| `GET /api/tweets` | `search`, `author`, `lang`, `posted_on_start`, `posted_on_end`, `tz` (mis. `Asia/Jakarta`), `apac_only`, `ot_only`, `confirmed_only`, `has_cve`, `signal` (`ot` \| `zero_day` \| `databreach` \| `report`) | `view_tweets` | Feed tweet keamanan siber terpantau (X Intel) beserta ekstraksi CVE, zero-day, data breach, dan korban. |
| `GET /api/tweets/stats` | Sama dengan filter `GET /api/tweets` | `view_tweets` | Statistik tweet ancaman & daftar `top_victims`. |

---

### I. PIR, RFI, Exec Brief, Recap, STIX 2.1 & Mindmap

| Endpoint | Parameter Penting | Permission | Kegunaan |
|---|---|---|---|
| `GET /api/pir` | `include_campaigns`, `campaign_days`, `X-Client-ID` | `view_intel` | Daftar Priority Intelligence Requirements (PIR) client, coverage, dan RFI tertaut. |
| `GET /api/pir/{pir_id}/articles` & `/coverage/weekly` | `pir_id`, `page`, `weeks` | `view_intel` | Artikel yang cocok dengan PIR dan tren coverage mingguan. |
| `GET /api/pir/{pir_id}/export` & `/export/docx` | `pir_id` | `view_intel` + `export_data` | Ekspor laporan PIR (JSON / DOCX). |
| `GET /api/rfi` & `/api/rfi/{rfi_id}` | `status`, `q`, `linked_pir`, `sort`, `X-Client-ID` | `view_intel` | Daftar & detail Request for Information (RFI). |
| `GET /api/exec/brief` & `/brief/dates` | `date` (`YYYY-MM-DD`) | `view_intel` | Membaca Executive Brief harian (Markdown) yang tersimpan (retensi 30 hari). |
| `GET /api/exec/dashboard` & `/dashboard-v2` | `days`, `incident_only`, `confirmed_only`, `X-Client-ID` | `view_intel` | Data papan eksekutif & analyst board (leaderboard aktor, velocity, sektor teratas). |
| `GET /api/recap/latest`, `/list`, `/{date}` | `kind` (`weekly` \| `daily`), `limit` | `view_intel` | Membaca rekap mingguan/harian beserta scorecard forecast. |
| `GET /api/stix/iocs` | `type`, `limit` (maks 2000) | `view_stix` | Unduh bundle STIX 2.1 berisi IOC indikator. |
| `GET /api/stix/article/{article_id}` | `article_id` | `view_stix` | Unduh bundle STIX 2.1 untuk 1 artikel (report + TTP + actor). |
| `GET /api/stix/ta/{actor_name}` | `actor_name` | `view_stix` | Unduh bundle STIX 2.1 profil Threat Actor. |
| `GET /api/stix/pirs` | `X-Client-ID` | `view_stix` | Unduh bundle STIX 2.1 PIR aktif sebagai `course-of-action`. |
| `GET /api/mindmap/{feature_type}/{doc_id}` | `feature_type`, `doc_id` | `wisemap_access` | Membaca diagram Mermaid (WiseMap) untuk CVE/PIR/entitas tertentu. |
| `GET /api/newsletter/history` & `/source-hints` | `page`, `page_size` | `view_newsletter` | Riwayat newsletter dan petunjuk paywall sumber. |

---

### J. Operasional & Kesehatan Platform — Permission: `view_ops`

| Endpoint | Kegunaan |
|---|---|
| `GET /api/data-health` | Status kesehatan pipeline 24 jam / 7 hari, kedalaman antrean Celery/Redis, dan grafik panggilan LLM per jam. |
| `GET /api/scraper` & `GET /api/scraper/health` | Daftar seluruh scraper beserta status run terakhir, jadwal berikutnya, dan ringkasan kesehatan fleet. |
| `GET /api/scraper/{scraper_id}`, `/{scraper_id}/runs`, `/{scraper_id}/items` | Detail konfigurasi, riwayat run, dan item hasil scrape dari 1 scraper. |
| `GET /api/changelog` | Riwayat versi Vareon yang sedang berjalan. |

---

## 4. Machine API (`/api/v2/*`) & TAXII 2.1 (`/taxii2/*`) — Khusus Token `vrn_...`

Jika kamu punya **Machine API Token (`vrn_...`)** dari admin (misalnya untuk integrasi SIEM/SOAR atau sinkronisasi bulk feed), endpoint yang tersedia adalah:

### A. REST Machine Feed (`/api/v2/*`)

| Endpoint | Scope Wajib | Parameter Utama | Output |
|---|---|---|---|
| `GET /api/v2/indicators` | `indicators:read` | `state` (default `active`, bisa `any`), `type`, `changed_after` (ISO 8601 dengan timezone), `cursor`, `limit` (1–5000), `format` (`json` \| `csv`) | Feed indikator bertipe keyset pagination (`next_cursor` atau header `X-Next-Cursor` pada CSV), otomatis difilter sesuai `max_tlp` token. |
| `GET /api/v2/entities` | `intel:read` | `type`, `changed_after`, `cursor`, `limit` (1–5000) | Feed entitas graf (JSON) dengan settle lag 60 detik dan filter `max_tlp`. |
| `GET /api/v2/relationships` | `intel:read` | `type`, `changed_after`, `cursor`, `limit` (1–5000) | Feed relasi antar-entitas (JSON). |
| `GET /api/v2/hunt-packs/{anchor_type}/{anchor_id}` | `hunt:read` | `days`, `include`, `sigma_per_technique`, `format` (`json` \| `zip`) | Paket hunting (Sigma, SPL, TTP, IOC) terfilter `max_tlp`. |

### B. TAXII 2.1 Server (`/taxii2/*`)

Wajib menyertakan header: `Accept: application/taxii+json;version=2.1`.

| Endpoint | Scope Wajib | Kegunaan |
|---|---|---|
| `GET /taxii2/` | `indicators:read` atau `intel:read` | TAXII Discovery (mengembalikan URL API root). |
| `GET /taxii2/api/` | Salah satu scope di atas | Info API root & `max_content_length`. |
| `GET /taxii2/api/collections/` | Salah satu scope di atas | Daftar koleksi yang boleh diakses token: **Indicators** (`6f0e1a52-6a43-4f0b-9b8e-2a7c1d9e4b10`) & **Vareon intel** (`c0b7e3d4-2f5a-4e91-8a6d-5b3c9f1e7a20`). |
| `GET /taxii2/api/collections/{collection_id}/objects/` | Sesuai koleksi | Mengambil objek STIX 2.1 (mendukung `added_after`, `next`, `limit` maks 1000, `match[id]`, `match[type]`, `match[version]`). |
| `GET /taxii2/api/collections/{collection_id}/manifest/` | Sesuai koleksi | Manifest ringkas ID & versi objek di koleksi. |
| `GET /taxii2/api/collections/{collection_id}/objects/{object_id}/` | Sesuai koleksi | Mengambil 1 objek STIX spesifik beserta `/versions/`. |

---

## 5. Contoh Request Cepat (`curl`)

Ganti `<HOST>` dengan alamat server Vareon kantor dan `<PAT_VRP>` dengan token `vrp_...` kamu. Flag `-k` dipakai jika server menggunakan sertifikat TLS self-signed.

```bash
# 1. Cek koneksi PAT (baca 1 artikel terbaru)
curl -k -s "https://<HOST>/api/articles?page_size=1" \
  -H "Authorization: Bearer <PAT_VRP>" \
  -H "X-Client-ID: default"

# 2. Lookup SHA-256 atau IP spesifik
curl -k -s "https://<HOST>/api/iocs/sha256/<SHA256_HASH>" \
  -H "Authorization: Bearer <PAT_VRP>"

curl -k -s "https://<HOST>/api/iocs/ip/1.2.3.4" \
  -H "Authorization: Bearer <PAT_VRP>"

# 3. Lookup IOC bertipe URL (pakai query search, bukan path)
curl -k -s -G "https://<HOST>/api/iocs" \
  --data-urlencode "ioc_type=url" \
  --data-urlencode "search=https://malicious.example/payload.bin" \
  -H "Authorization: Bearer <PAT_VRP>"

# 4. Cari entitas Threat Actor & ambil Hunting Pack (Sigma + SPL + IOC)
curl -k -s -G "https://<HOST>/api/entities" \
  --data-urlencode "q=APT28" \
  --data-urlencode "type=intrusion-set" \
  -H "Authorization: Bearer <PAT_VRP>"

curl -k -s "https://<HOST>/api/hunt-packs/entity/<ENTITY_ID>?days=90" \
  -H "Authorization: Bearer <PAT_VRP>"

# 5. Lookup CVE di mirror lokal + D3FEND countermeasures untuk teknik ATT&CK
curl -k -s "https://<HOST>/api/cve-db/CVE-2024-3400" \
  -H "Authorization: Bearer <PAT_VRP>" \
  -H "X-Client-ID: default"

curl -k -s "https://<HOST>/api/mitre/d3fend/T1059.001" \
  -H "Authorization: Bearer <PAT_VRP>"

# 6. Contoh Machine Token (vrn_...) untuk bulk feed IOC aktif (format CSV)
curl -k -s "https://<HOST>/api/v2/indicators?state=active&limit=100&format=csv" \
  -H "Authorization: Bearer <TOKEN_VRN>"
```

---

## 6. Endpoint yang Sudah Terintegrasi di AI-SOC-Agent

Integrasi Vareon di `AI-SOC-Agent` (dikonfigurasi lewat **Settings → Integrations → Threat intel**) saat ini menggunakan PAT `vrp_...` read-only untuk memanggil endpoint berikut:

- **Auto-Triage Enrichment (otomatis & di-cache lokal di tabel `cti_lookups`)**:
  - `GET /api/iocs/sha256/{hash}` — sebagai sumber **Tier 1** sebelum VirusTotal (Tier 2).
  - `GET /api/iocs/{type}/{value}` & `GET /api/iocs?ioc_type=url&search=...` — multi-IOC enrichment dari alert, command line, decoded payload, dan telemetry NGSIEM (IP publik, domain eksternal, URL, MD5, SHA256 tambahan).
  - `GET /api/entities/resolve`, `GET /api/entities`, `GET /api/articles`, `GET /api/entities/{id}/stories`, & `GET /api/entities/{id}/cves` — contextual lookup entitas (malware/tool/TA), CVE tertaut, dan artikel CTI terkait untuk artefak non-generik (mis. binary karantina seperti `artex`, `chisel`, `rclone`), lengkap dengan stoplist binary OS anti-noise.
  - `GET /api/cve-db/{cve_id}` & `GET /api/crossref/cve/{cve_id}` — auto-enrichment CVE (CVSS, CISA KEV, EPSS, status techstack internal, PIR terkait).
  - `GET /api/ta/watchlist-names` — pencocokan otomatis Threat Actor terhadap watchlist organisasi (`X-Client-ID`, di-cache 1 jam).
  - `GET /api/mitre/d3fend/{technique_id}` — countermeasures MITRE D3FEND untuk teknik pada alert.
- **Interactive Sessions Chat (10 MCP Tools Read-Only)**:
  - `vareon_lookup_ioc` → `/api/iocs/{type}/{value}` + `/api/iocs/ta-links/{type}/{value}`
  - `vareon_search_entities` → `/api/entities`
  - `vareon_get_entity_profile` → `/api/entities/{id}` + `/attack` + `/indicators`
  - `vareon_get_hunt_pack` → `/api/hunt-packs/{anchor_type}/{anchor_id}`
  - `vareon_lookup_cve` → `/api/cve-db/{cve_id}` (fallback ke `/api/cve/lookup/{cve_id}`)
  - `vareon_get_d3fend` → `/api/mitre/d3fend/{technique_id}`
  - `vareon_search_articles` → `/api/articles`
  - `vareon_ransomware_victims` → `/api/ransomware/victims`
  - `vareon_threat_briefing` → `/api/spikes` + `/api/clusters/recent`
  - `vareon_crossref` → `/api/crossref/cve/{cve_id}` & `/api/crossref/ta/{actor_name}`

### Endpoint Potensial untuk Pengembangan Berikutnya (Opsional)

Jika ke depan ingin memperluas kemampuan SOC Agent tanpa mengubah kode Vareon, beberapa endpoint read-only yang masih bisa ditambah antara lain:
- `GET /api/tweets` — cek sinyal zero-day / PoC terbaru di X Intel sebelum masuk artikel berita.
- `GET /api/exec/brief` — membaca Executive Brief harian untuk ringkasan manajemen.
