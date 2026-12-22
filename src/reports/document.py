"""Put a report together as chapters of text, lists and tables. Pure functions: no I/O.

Every fact (time, account, host, hash, command line, verdict) is printed here from the stored data. The model's
words are used only for the narrative, and for which telemetry events belong on the timeline.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, Dict, List, Optional

from .incident import AlertItem, Event, Incident, telemetry_events

MISSING = "tidak tercatat di data"
NOT_ANALYSED = "belum dianalisis"
TRIAGE_MASKED = "[email disamarkan saat triage]"
_STORED_TOKEN = re.compile(r"<email-\d+>")
# Events of one command this close together are one run of it, and an alert this long after a process is about it.
_SAME_PROCESS = timedelta(seconds=60)
_ALERT_LAG = timedelta(minutes=10)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des")
_VERDICTS = {
    "true_positive": "True positive", "false_positive": "False positive", "benign": "Benign",
    "suspicious": "Suspicious", "inconclusive": "Inconclusive",
}


def without_stored_tokens(node: Any) -> Any:
    """A copy with triage's own <email-N> tokens written out in words.

    Findings and events are stored masked, each triage job numbering on its own. A report numbers addresses
    again, so a stored token left as it is would be read, or restored, as somebody else's address.
    """
    if isinstance(node, str):
        return _STORED_TOKEN.sub(TRIAGE_MASKED, node)
    if isinstance(node, list):
        return [without_stored_tokens(item) for item in node]
    if isinstance(node, dict):
        return {key: without_stored_tokens(value) for key, value in node.items()}
    return node


def _parse_time(value: Any) -> Optional[datetime]:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)  # stored times are naive UTC


def format_time(value: Any, tz: Optional[tzinfo] = None, seconds: bool = False) -> str:
    """"14 Des 2026 10:02 (UTC+07:00)", in ``tz`` or in this machine's zone."""
    parsed = _parse_time(value)
    if parsed is None:
        return MISSING
    local = parsed.astimezone(tz)
    offset = local.strftime("%z")
    clock = f"{local:%H:%M:%S}" if seconds else f"{local:%H:%M}"
    return (f"{local.day} {_MONTHS[local.month - 1]} {local.year} {clock} "
            f"(UTC{offset[:3]}:{offset[3:5]})")


def _cell(value: Any) -> str:
    text = "" if value is None else str(value).strip()
    return text or MISSING


def _text(text: Any) -> Dict[str, Any]:
    return {"type": "text", "text": _cell(text)}


def _list(items: List[Any]) -> Dict[str, Any]:
    return {"type": "list", "items": [_cell(v) for v in items]} if items else _text(MISSING)


def _table(head: List[str], rows: List[List[Any]], widths: Optional[List[str]] = None) -> Dict[str, Any]:
    block = {"type": "table", "head": head, "rows": [[_cell(c) for c in row] for row in rows]}
    if widths:
        block["widths"] = widths  # fixed columns, so a long command line or host cannot squeeze the others
    return block


def _payload(item: AlertItem) -> Dict[str, Any]:
    return item.record.get("payload") or {}


def _process(item: AlertItem) -> Dict[str, Any]:
    return _payload(item).get("process") or {}


def _host(item: AlertItem) -> str:
    return _cell(_payload(item).get("hostname") or item.record.get("endpoint_id"))


def _verdict(item: AlertItem) -> str:
    if not item.finding:
        return NOT_ANALYSED
    verdict = item.finding.get("verdict")
    return _VERDICTS.get(verdict, _cell(verdict))


def _analyst(item: AlertItem) -> str:
    status, resolution = _payload(item).get("status"), _payload(item).get("resolution")
    if not status:
        return MISSING
    words = str(status).replace("_", " ")
    return f"{words} ({str(resolution).replace('_', ' ')})" if resolution else words


def _users(members: List[AlertItem]) -> Dict[str, Any]:
    counts: Dict[tuple, int] = {}
    for item in members:
        key = (_cell(_process(item).get("user")), _host(item))
        counts[key] = counts.get(key, 0) + 1
    return _table(["Akun", "Host", "Jumlah alert"], [[user, host, n] for (user, host), n in counts.items()])


def _event_words(event: Event) -> str:
    fields = event.fields
    name = fields.get("#event_simpleName") or fields.get("event_simpleName") or fields.get("name") or "event"
    detail = str(fields.get("FileName") or fields.get("TargetFileName") or fields.get("file.name") or "")
    return f"{name}: {detail}" if detail else str(name)


def _command(text: Any) -> str:
    return " ".join(str(text or "").split())


def _timeline(members: List[AlertItem], narrative: Dict[str, Any], tz: Optional[tzinfo]) -> Dict[str, Any]:
    """What happened on the host, one line per process: the events the model picked, and what raised the alerts."""
    picked = {e["id"]: str(e.get("keterangan") or "").strip() for e in narrative.get("event_timeline") or []}
    lines: List[Dict[str, Any]] = []
    events = telemetry_events(members)  # oldest first

    def line_of(what: str, at: datetime, within: timedelta) -> Optional[Dict[str, Any]]:
        return next((line for line in lines if line["what"] == what and abs(at - line["at"]) <= within), None)

    def new_line(what: str, at: datetime, note: str, at_alert: bool = False) -> Dict[str, Any]:
        lines.append({"what": what, "at": at, "note": note, "pids": set(), "alerts": [], "at_alert": at_alert})
        return lines[-1]

    for event in events:
        if event.id not in picked:
            continue
        what = _command(event.fields.get("CommandLine")) or _event_words(event)
        line = line_of(what, event.at, _SAME_PROCESS) or new_line(what, event.at, picked[event.id])
        line["note"] = line["note"] or picked[event.id]
        process = event.fields.get("TargetProcessId") or event.fields.get("RawProcessId")
        if process:
            line["pids"].add(str(process))
    for number, item in enumerate(members, 1):
        at = _parse_time(item.record.get("created_at")) or datetime.max.replace(tzinfo=timezone.utc)
        what = _command(_process(item).get("command_line")) or _cell(item.record.get("description"))
        line = line_of(what, at, _ALERT_LAG)
        if line is None:
            # The alert is raised after its process ran: use the process's own time when the telemetry has it.
            ran = next((e for e in events if _command(e.fields.get("CommandLine")) == what and abs(e.at - at) <= _ALERT_LAG), None)
            line = new_line(what, ran.at, "") if ran else new_line(what, at, "", at_alert=True)
        line["alerts"].append(f"A{number}")

    rows = []
    for line in sorted(lines, key=lambda entry: entry["at"]):
        what = line["what"] if len(line["what"]) <= 200 else line["what"][:200] + "…"
        if len(line["pids"]) > 1:
            what += f" ({len(line['pids'])} proses)"
        alerts = ", ".join(line["alerts"])
        if line["note"]:
            note = f"{line['note']} (alert {alerts})" if alerts else line["note"]
        else:
            note = f"Alert {alerts}" + (" (jam munculnya alert)" if line["at_alert"] else "") if alerts else "-"
        rows.append([format_time(line["at"], tz, seconds=True), what, note])
    return _table(["Waktu", "Proses", "Keterangan"], rows, ["22%", "43%", "35%"])


def _first_notice(item: AlertItem, tz: Optional[tzinfo]) -> Dict[str, Any]:
    record = item.record
    return _table(["Waktu", "Severity", "Host", "Alert"],
                  [[format_time(record.get("created_at"), tz), record.get("severity"), _host(item),
                    record.get("description")]],
                  ["22%", "12%", "28%", "38%"])


def _alerts_table(members: List[AlertItem], tz: Optional[tzinfo]) -> Dict[str, Any]:
    rows = []
    for number, item in enumerate(members, 1):
        repeats = item.record.get("duplicate_count") or 0
        rows.append([
            f"A{number}" + (f" (berulang {repeats} kali)" if repeats else ""),
            format_time(item.record.get("created_at"), tz, seconds=True),
            _process(item).get("user"),
            _process(item).get("command_line"),
            str(_payload(item).get("disposition") or "").rstrip("."),
        ])
    return _table(["Alert", "Jam", "Akun", "Command line", "Aksi Falcon"], rows, ["9%", "16%", "9%", "46%", "20%"])


def _hash_verdict(results: Dict[str, Dict[str, Any]]) -> str:
    """One answer per file. "Not found" is no proof that a file is good, so it is not called clean."""
    for status, words in (("found", "TERDETEKSI"), ("clean", "bersih")):
        said = [f"{source}: {result.get('summary')}" for source, result in results.items()
                if result.get("status") == status]
        if said:
            return f"{words} ({'; '.join(said)})"
    return "tidak dikenal sumber intel"


def _hashes(members: List[AlertItem]) -> Dict[str, Any]:
    """One line per file, however many alerts and intel sources name it."""
    files: Dict[str, Dict[str, Any]] = {}
    for item in members:
        intel = (item.finding or {}).get("intel")
        for entry in intel if isinstance(intel, list) else []:
            sha = entry.get("sha256")
            if not sha or entry.get("error"):
                continue
            known = files.setdefault(sha, {"name": entry.get("role") or "file", "results": {}})
            for result in entry.get("results") or []:
                known["results"].setdefault(result.get("source"), result)
    rows = [[known["name"], sha, _hash_verdict(known["results"])] for sha, known in files.items()]
    unchecked: Dict[str, List[str]] = {}
    for number, item in enumerate(members, 1):
        sha = item.record.get("file_hash")
        if sha and sha not in files:
            unchecked.setdefault(sha, []).append(f"A{number}")
    rows += [[", ".join(labels), sha, "tidak dicek"] for sha, labels in unchecked.items()]
    if not rows:
        return _text(f"Hash file {MISSING}.")
    return _table(["File", "SHA-256", "Hasil cek"], rows, ["18%", "47%", "35%"])


def _cti_iocs(members: List[AlertItem]) -> Optional[Dict[str, Any]]:
    """Concise table of confirmed Vareon CTI multi-IOC hits (IP, domain, URL, MD5), when present."""
    seen: Dict[tuple, List[str]] = {}
    for item in members:
        cti = (item.finding or {}).get("cti")
        if not isinstance(cti, dict):
            continue
        for entry in cti.get("iocs") or []:
            if not isinstance(entry, dict) or entry.get("status") != "found":
                continue
            key = (str(entry.get("ioc_type") or ""), str(entry.get("value") or ""))
            if not key[1] or key in seen:
                continue
            seen[key] = [
                str(entry.get("ioc_type") or "ioc").upper(),
                str(entry.get("value") or ""),
                f"TERDETEKSI ({entry.get('source') or 'Vareon'}: {entry.get('summary') or ''})",
            ]
    if not seen:
        return None
    return _table(["Tipe IOC", "Indikator", "Hasil Vareon CTI"], list(seen.values()), ["14%", "44%", "42%"])


def _cti_context(members: List[AlertItem]) -> Optional[Dict[str, Any]]:
    """Contextual Vareon CTI table (watchlist, CVEs, matched entities, related articles, D3FEND), when present."""
    rows: List[List[str]] = []
    seen_keys: set = set()

    def add_row(key: tuple, category: str, finding_text: str, detail: str) -> None:
        if not finding_text or key in seen_keys:
            return
        seen_keys.add(key)
        rows.append([category, finding_text, detail])

    for item in members:
        cti = (item.finding or {}).get("cti")
        if not isinstance(cti, dict) or cti.get("error"):
            continue
        wl = [str(w).strip() for w in (cti.get("watchlist_matches") or []) if isinstance(w, str) and w.strip()]
        if wl:
            add_row(
                ("watchlist", ",".join(sorted(w.lower() for w in wl))),
                "Watchlist TA",
                ", ".join(wl[:6]),
                "Cocok dengan watchlist Threat Actor organisasi di Vareon",
            )
        for cve in (cti.get("cves") or [])[:4]:
            if not isinstance(cve, dict) or not cve.get("cve_id"):
                continue
            cid = str(cve["cve_id"])
            bits: List[str] = []
            if cve.get("cvss_score") is not None:
                sev = f" {cve['severity']}" if cve.get("severity") else ""
                bits.append(f"CVSS {cve['cvss_score']}{sev}")
            if cve.get("cisa_kev"):
                bits.append("CISA KEV")
            if cve.get("in_techstack"):
                bits.append("Masuk techstack internal")
            pirs = [str(p) for p in (cve.get("pirs") or []) if p][:2]
            if pirs:
                bits.append("PIR: " + ", ".join(pirs))
            if cve.get("summary"):
                bits.append(str(cve["summary"])[:140])
            add_row(("cve", cid), "CVE Vareon", cid, "; ".join(bits) or "Tercatat di Vareon CVE DB")

        for ent in (cti.get("entities") or [])[:4]:
            if not isinstance(ent, dict) or not ent.get("name"):
                continue
            ename = str(ent["name"])
            etype = str(ent.get("type") or "entity")
            bits = []
            if ent.get("mentions_30d") is not None:
                bits.append(f"{ent['mentions_30d']} sebutan (30h)")
            if ent.get("description"):
                bits.append(str(ent["description"])[:150])
            add_row(("entity", ename.lower()), "Entitas CTI", f"{ename} ({etype})", "; ".join(bits) or "Dikenali di Vareon")

        for art in (cti.get("articles") or [])[:3]:
            if not isinstance(art, dict) or not art.get("title"):
                continue
            title = str(art["title"])[:110]
            meta = " · ".join(p for p in (art.get("source"), art.get("posted_on")) if p)
            summary = str(art.get("summary") or "")[:120]
            detail = " — ".join(p for p in (meta, summary) if p) or "Artikel CTI terkait di Vareon"
            add_row(("article", title.lower()), "Artikel CTI", title, detail)

        tech = cti.get("technique")
        if isinstance(tech, dict) and isinstance(tech.get("countermeasures"), list) and tech["countermeasures"]:
            tid = str(tech.get("technique_id") or "")
            cms = [
                f"{c.get('id', '')} {c.get('name', '')}".strip()
                for c in tech["countermeasures"][:5]
                if isinstance(c, dict) and c.get("name")
            ]
            if tid and cms:
                add_row(("d3fend", tid), "MITRE D3FEND", tid, ", ".join(cms))

    if not rows:
        return None
    return _table(["Kategori", "Temuan CTI Vareon", "Keterangan"], rows, ["16%", "34%", "50%"])


def build_document(
    incident: Incident, narrative: Dict[str, Any], *, refreshed: bool, tz: Optional[tzinfo] = None
) -> Dict[str, Any]:
    """The report as ``{"title", "notice", "sections"}``; every value in a block is a string."""
    members = incident.members
    name = _cell(narrative.get("nama_kejadian"))
    highest = max(members, key=lambda item: item.record.get("severity_rank") or 0).record.get("severity")

    evidence = [_text(narrative.get("pengantar_evidence")), _alerts_table(members, tz), _hashes(members)]
    cti_table = _cti_iocs(members)
    if cti_table is not None:
        evidence.append(cti_table)
    cti_ctx_table = _cti_context(members)
    if cti_ctx_table is not None:
        evidence.append(cti_ctx_table)

    notice = None
    if not refreshed:
        seen = [t for t in (_parse_time(item.record.get("last_seen_at")) for item in members) if t]
        notice = ("Status dari Falcon tidak bisa dibaca ulang; memakai data per poll terakhir: "
                  f"{format_time(max(seen) if seen else None, tz)}.")

    def section(number: str, title: str, *blocks: Dict[str, Any]) -> Dict[str, Any]:
        return {"number": number, "title": title, "blocks": list(blocks)}

    return without_stored_tokens({
        "title": f"Laporan Alert: {name}",
        "notice": notice,
        "meta": {"host": _host(members[0]), "severity": highest, "priority": narrative.get("prioritas"),
                 "alerts": len(members)},  # what the list of saved reports shows
        "sections": [
            section("1", "Deskripsi Kejadian", _text(narrative.get("deskripsi"))),
            section("2", "User Terdampak", _users(members)),
            section("3", "Timeline", _timeline(members, narrative, tz)),
            section("4", "Penanganan Alert"),
            section("4.1", "Identifikasi"),
            section("4.1.1", f"Pemberitahuan Awal {name}", _first_notice(members[0], tz)),
            section("4.1.2", "Analisis Awal dan Pengumpulan Evidence", *evidence),
            section("4.2", "Triase"),
            section("4.2.1", "Penentuan Severity dan Prioritas",
                    _table(["Severity tertinggi", "Prioritas"], [[highest, narrative.get("prioritas")]]),
                    _text(narrative.get("alasan_prioritas"))),
            section("4.3", "Investigasi"),
            section("4.3.1", "Analisis Aktivitas", _text(narrative.get("analisis_aktivitas"))),
            section("4.4", "Rekomendasi Remediasi", _list(narrative.get("rekomendasi") or [])),
            section("5", "Kesimpulan",
                    _table(["Alert", "Verdict agent (second opinion)", "Keputusan analis"],
                           [[f"A{n}", _verdict(item), _analyst(item)] for n, item in enumerate(members, 1)]),
                    _text(narrative.get("kesimpulan"))),
            section("6", "Lessons Learned", _list(narrative.get("lessons_learned") or [])),
        ],
    })
