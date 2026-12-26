"""Batch intake runner for ClueHunter samples (text, screenshot, and audio -> SQLite / JSON)."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from app.extract import extract_from_sample_file, load_sample_manifest
from app.models import MessageRecord
from app.sarvam import SarvamAPIError, SarvamClient
from app.storage import ClueStore, DEFAULT_DB_PATH


def ingest_samples_directory(
    samples_dir: Path,
    *,
    store: ClueStore | None = None,
    client: SarvamClient | None = None,
    source_types: set[str] | None = None,
    limit: int | None = None,
    test_mode: bool | None = None,
    regex_only: bool = False,
    use_cache: bool = True,
) -> tuple[list[MessageRecord], list[dict[str, str]]]:
    """Ingest sample manifests in sorted order, persisting each valid record when ``store`` is set."""
    manifest_paths = sorted(samples_dir.glob("S-*.json"))
    records: list[MessageRecord] = []
    errors: list[dict[str, str]] = []

    selected: list[Path] = []
    for path in manifest_paths:
        if source_types:
            try:
                manifest = load_sample_manifest(path)
            except (OSError, ValueError) as exc:
                errors.append({"sample": path.name, "error": str(exc)})
                continue
            if manifest.get("source_type") not in source_types:
                continue
        selected.append(path)
        if limit is not None and len(selected) >= limit:
            break

    sarvam = client or SarvamClient()
    for path in selected:
        try:
            record = extract_from_sample_file(
                path,
                client=sarvam,
                test_mode=test_mode,
                regex_only=regex_only,
                use_cache=use_cache,
            )
            if store is not None:
                store.save_record(record)
            records.append(record)
        except (FileNotFoundError, ValueError, KeyError, SarvamAPIError) as exc:
            errors.append({"sample": path.name, "error": str(exc)})

    return records, errors


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.ingest",
        description="Batch-ingest ClueHunter samples (text, screenshots, audio) into SQLite / JSON.",
    )
    parser.add_argument("--samples-dir", type=Path, default=Path("data/samples"))
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="SQLite output database path.")
    parser.add_argument("--no-db", action="store_true", help="Do not write records to SQLite.")
    parser.add_argument(
        "--source-type",
        action="append",
        choices=["text", "screenshot", "audio"],
        default=None,
        help="Optional filter (repeatable) to ingest only selected modalities.",
    )
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of samples to ingest.")
    parser.add_argument("--test-mode", action="store_true", default=None, help="Accept synthetic +91 00000 00XXX phones.")
    parser.add_argument("--regex-only", action="store_true", help="Skip Sarvam-105B cue extraction.")
    parser.add_argument("--no-cache", action="store_true", help="Bypass local Sarvam disk cache.")
    parser.add_argument("--out-json", type=Path, default=None, help="Optional path to dump all extracted records as JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    store = None if args.no_db else ClueStore(args.db)
    source_types = set(args.source_type) if args.source_type else None
    test_mode = True if args.test_mode else None

    records, errors = ingest_samples_directory(
        args.samples_dir,
        store=store,
        source_types=source_types,
        limit=args.limit,
        test_mode=test_mode,
        regex_only=args.regex_only,
        use_cache=not args.no_cache,
    )

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        dumped = [r.model_dump(exclude_none=True) for r in records]
        args.out_json.write_text(json.dumps(dumped, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    summary: dict[str, Any] = {
        "ingested": len(records),
        "errors": len(errors),
        "by_source_type": dict(Counter(r.source_type for r in records)),
        "by_language": dict(Counter(r.language for r in records)),
        "total_indicators": sum(len(r.indicators) for r in records),
        "total_cues": sum(len(r.cues) for r in records),
        "db_path": None if args.no_db else str(args.db),
    }
    if errors:
        summary["error_details"] = errors

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
