"""Knowledge-base sources, their manifest, and retrieval for alerts (design: "ChromaDB collections", RAG).

Sources (each recorded in KB_DIR/manifest.json with version, licence and SHA-256, and copied
into KB_DIR/sources so the derived ChromaDB collection can be rebuilt at any time):
  - MITRE ATT&CK Enterprise STIX bundle: one chunk per current technique (revoked and
    deprecated techniques are skipped). Licence: MITRE ATT&CK terms of use, attribution required.
  - Local text or Markdown documents you supply (for example NIST SP 800-61 saved as text):
    chunked by heading, then by size.
Retrieved passages always carry their document, version and section; when ChromaDB is down
the retrieval result says "unavailable" and explanations fall back to templates.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import Settings
from app.knowledge.store import KB_COLLECTION, KnowledgeStore, KnowledgeUnavailable

ATTACK_DOCUMENT = "MITRE ATT&CK Enterprise"
ATTACK_LICENCE = "MITRE ATT&CK terms of use; (c) The MITRE Corporation; reproduced with attribution"
ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
CITATION = re.compile(r"\(Citation:[^)]*\)")
CHUNK_CHARS = 1500


class SourceError(Exception):
    """A knowledge source cannot be loaded; the message says why."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --- ATT&CK --------------------------------------------------------------------------------


def parse_attack(path: Path) -> tuple[str, dict[str, dict[str, Any]], list[tuple[str, str]]]:
    """(version, technique index by id, chunks). Each chunk's section starts with its technique id."""
    """(version, technique index by id, chunks). Version: the collection's version, else the file hash prefix."""
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
        objects = bundle["objects"]
    except (OSError, ValueError, KeyError, TypeError):
        raise SourceError(f"{path.name} is not a STIX bundle") from None
    version = next((str(o.get("x_mitre_version")) for o in objects
                    if o.get("type") == "x-mitre-collection" and o.get("x_mitre_version")), None)
    index: dict[str, dict[str, Any]] = {}
    chunks: list[tuple[str, str]] = []
    for item in objects:
        if item.get("type") != "attack-pattern":
            continue
        technique_id = next((r.get("external_id") for r in item.get("external_references", [])
                             if r.get("source_name") == "mitre-attack"), None)
        if not technique_id:
            continue
        retired = bool(item.get("revoked") or item.get("x_mitre_deprecated"))
        tactics = [p["phase_name"] for p in item.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        index[technique_id] = {"name": item.get("name", ""), "retired": retired, "tactics": tactics}
        if retired:
            continue
        description = CITATION.sub("", item.get("description", "")).strip()
        chunks.append((f"{technique_id} {item.get('name', '')}",
                       f"{technique_id} {item.get('name', '')} (tactics: {', '.join(tactics) or 'none'}). "
                       f"{description}"[:4000]))
    if not index:
        raise SourceError(f"{path.name} contains no ATT&CK techniques")
    return version or f"sha256:{_sha256(path)[:12]}", index, chunks


def _technique_meta(chunks: list[tuple[str, str]]) -> list[dict[str, Any]]:
    return [{"technique_id": section.split(" ", 1)[0]} for section, _ in chunks]


def check_mapping(index: dict[str, dict[str, Any]], mapped: dict[str, str]) -> list[str]:
    """Problems with technique ids used in intel.yaml: unknown, retired, or a different name."""
    problems = []
    for technique_id, name in sorted(mapped.items()):
        entry = index.get(technique_id)
        if entry is None:
            problems.append(f"{technique_id} is not in the ATT&CK data")
        elif entry["retired"]:
            problems.append(f"{technique_id} is revoked or deprecated")
        elif entry["name"].lower() not in name.lower():
            problems.append(f"{technique_id} is named '{entry['name']}' in ATT&CK, '{name}' in intel.yaml")
    return problems


# --- Local documents --------------------------------------------------------------------------


def chunk_document(text: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    heading, buffer = "Introduction", []
    for line in text.splitlines():
        match = re.match(r"^#{1,6}\s+(.*)", line)
        if match:
            if "".join(buffer).strip():
                sections.append((heading, "\n".join(buffer).strip()))
            heading, buffer = match.group(1).strip()[:120], []
        else:
            buffer.append(line)
    if "".join(buffer).strip():
        sections.append((heading, "\n".join(buffer).strip()))
    chunks = []
    for heading, body in sections:
        paragraphs, current, part = re.split(r"\n\s*\n", body), "", 1
        for paragraph in paragraphs:
            if current and len(current) + len(paragraph) > CHUNK_CHARS:
                chunks.append((f"{heading} (part {part})", current.strip()))
                current, part = "", part + 1
            current += paragraph + "\n\n"
        if current.strip():
            chunks.append((heading if part == 1 else f"{heading} (part {part})", current.strip()))
    return chunks


# --- Manifest -------------------------------------------------------------------------------


def manifest_path(settings: Settings) -> Path:
    return settings.kb_dir / "manifest.json"


def read_manifest(settings: Settings) -> list[dict[str, Any]]:
    path = manifest_path(settings)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def _record(settings: Settings, source: Path, entry: dict[str, Any]) -> dict[str, Any]:
    digest = _sha256(source)
    stored = settings.kb_dir / "sources" / f"{digest}{source.suffix.lower()}"
    stored.parent.mkdir(parents=True, exist_ok=True)
    if not stored.exists():
        shutil.copyfile(source, stored)
    entry = {**entry, "sha256": digest, "source_file": stored.name, "loaded_at": datetime.now(timezone.utc).isoformat()}
    manifest = [e for e in read_manifest(settings) if e["document"] != entry["document"]] + [entry]
    manifest_path(settings).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return entry


def load_attack(settings: Settings, store: KnowledgeStore, path: Path) -> dict[str, Any]:
    version, index, chunks = parse_attack(path)
    count = store.add_chunks(ATTACK_DOCUMENT, version, ATTACK_LICENCE, chunks, _technique_meta(chunks))
    return {**_record(settings, path, {"document": ATTACK_DOCUMENT, "kind": "attack_stix", "version": version,
                                       "licence": ATTACK_LICENCE, "chunks": count}), "techniques": len(index)}


def load_document(settings: Settings, store: KnowledgeStore, path: Path, title: str, version: str,
                  licence: str) -> dict[str, Any]:
    if path.suffix.lower() not in (".txt", ".md"):
        raise SourceError("only .txt and .md documents are accepted (save PDFs as text first)")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise SourceError(f"{path.name} is not readable UTF-8 text") from None
    chunks = chunk_document(text)
    if not chunks:
        raise SourceError(f"{path.name} has no text")
    count = store.add_chunks(title, version, licence, chunks)
    return _record(settings, path, {"document": title, "kind": "text", "version": version, "licence": licence,
                                    "chunks": count})


def rebuild(settings: Settings, store: KnowledgeStore) -> list[dict[str, Any]]:
    """Recreate kb_documents from the manifest's stored source files."""
    client = store.client()
    existing = {getattr(c, "name", c) for c in client.list_collections()}
    if KB_COLLECTION in existing:
        client.delete_collection(KB_COLLECTION)
    results = []
    for entry in read_manifest(settings):
        source = settings.kb_dir / "sources" / entry["source_file"]
        extra = None
        if entry["kind"] == "attack_stix":
            version, _, chunks = parse_attack(source)
            extra = _technique_meta(chunks)
        else:
            version, chunks = entry["version"], chunk_document(source.read_text(encoding="utf-8"))
        results.append({"document": entry["document"],
                        "chunks": store.add_chunks(entry["document"], version, entry["licence"], chunks, extra)})
    return results


# --- Retrieval for one alert -----------------------------------------------------------------


def retrieve_for_alert(store: KnowledgeStore, category: str, techniques: list[dict[str, Any]],
                       per_query: int = 2) -> dict[str, Any]:
    """Exact ATT&CK passages for the alert's techniques, plus guidance passages (other documents) by similarity."""
    passages: list[dict[str, Any]] = []
    try:
        for technique in techniques[:5]:
            found = store.technique(technique["id"])
            if found is not None:
                passages.append({"document": found.document, "version": found.version, "section": found.section,
                                 "licence": found.licence, "match": "exact technique id", "text": found.text[:1200]})
        query = f"{category.replace('_', ' ')} incident detection analysis containment"
        for p in store.search(query, n=per_query, document=f"!{ATTACK_DOCUMENT}"):
            passages.append({"document": p.document, "version": p.version, "section": p.section, "licence": p.licence,
                             "match": f"similarity (distance {p.distance})", "text": p.text[:1200]})
    except KnowledgeUnavailable as error:
        return {"status": "unavailable", "reason": str(error), "passages": [],
                "fallback": "explanations use templates only"}
    if not passages:
        return {"status": "empty", "reason": "the knowledge base has no matching documents "
                "(python -m app.cli kb-load-attack, kb-add-document)", "passages": []}
    return {"status": "ok", "passages": passages}
