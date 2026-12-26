"""Day 3 Stage 1 runner: build 40-sample live demo cache and run latency/compression/codec benchmarks.

Usage:
    python -m eval.benchmark --all
    python -m eval.benchmark --build-demo-cache
    python -m eval.benchmark --run-benchmarks
"""

from __future__ import annotations

import argparse
import difflib
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.agent import run_hunt
from app.extract import (
    CUE_SYSTEM_PROMPT,
    _parse_cue_response,
    extract_from_sample_file,
    extract_indicators,
    load_sample_manifest,
    resolve_sample_media,
    sanitize_for_prompt_fence,
    verify_and_filter_cues,
)
from app.languages import INDIAN_LANGUAGES
from app.link import link_records
from app.lookups import LookupService
from app.models import MessageRecord
from app.report import build_campaign_warning, translate_campaign_warning
from app.sarvam import SarvamAPIError, SarvamClient, probe_audio_duration_seconds
from app.storage import compute_bytes_sha256, compute_text_sha256
from eval.score import DEFAULT_ANSWER_KEY_PATH, evaluate_predictions

SAMPLES_DIR = Path("data/samples")
FIXTURES_DIR = Path("data/fixtures")
DEMO_RECORDS_PATH = Path("data/demo_records.json")
EVAL_SUMMARY_PATH = Path("data/eval_summary.json")
DEMO_HUNTS_PATH = Path("data/demo_hunts.json")
DEMO_WARNINGS_PATH = Path("data/demo_warnings.json")
BENCHMARK_SUMMARY_PATH = Path("data/benchmark_summary.json")

HERO_HUNT_SEEDS = ["S-001", "S-010", "S-024", "S-028"]
REASONING_BENCH_SEEDS = ["S-001", "S-010", "S-015", "S-024", "S-038"]


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_demo_cache(client: SarvamClient) -> tuple[list[MessageRecord], dict[str, Any]]:
    """Run all 40 samples through the live (disk-cached) pipeline and emit committed demo artifacts."""
    manifests = sorted(SAMPLES_DIR.glob("S-*.json"))
    print(f"[stage1] Extracting all {len(manifests)} samples (test_mode=True, disk-cached)...", flush=True)

    records: list[MessageRecord] = []
    enriched_records: list[dict[str, Any]] = []
    extraction_timings: list[dict[str, Any]] = []

    for mpath in manifests:
        sample = load_sample_manifest(mpath)
        meta: dict[str, Any] = {}
        t0 = time.perf_counter()
        record = extract_from_sample_file(
            mpath,
            client=client,
            test_mode=True,
            regex_only=False,
            use_cache=True,
            meta_out=meta,
        )
        elapsed = round(time.perf_counter() - t0, 3)

        media_file: str | None = None
        if record.source_type == "screenshot":
            img_path = resolve_sample_media(mpath, str(sample["image_path"]))
            content_sha = compute_bytes_sha256(img_path.read_bytes())
            media_file = img_path.name
        elif record.source_type == "audio":
            aud_path = resolve_sample_media(mpath, str(sample["audio_path"]))
            content_sha = compute_bytes_sha256(aud_path.read_bytes())
            media_file = aud_path.name
        else:
            content_sha = compute_text_sha256(record.text)

        text_sha = compute_text_sha256(record.text)
        dumped = record.model_dump(exclude_none=True)
        dumped["content_sha256"] = content_sha
        dumped["text_sha256"] = text_sha
        dumped["ocr_confidence"] = meta.get("ocr_confidence")
        dumped["media_file"] = media_file
        if meta.get("duration_seconds") is not None:
            dumped["duration_seconds"] = round(float(meta["duration_seconds"]), 2)

        records.append(record)
        enriched_records.append(dumped)
        extraction_timings.append(
            {
                "id": record.id,
                "source_type": record.source_type,
                "language": record.language,
                "elapsed_s": elapsed,
                "indicators": len(record.indicators),
                "cues": len(record.cues),
                "ocr_confidence": meta.get("ocr_confidence"),
                "media_cached": meta.get("media_cached"),
            }
        )
        print(
            f"  {record.id} [{record.source_type:<10} {record.language:<5}] "
            f"ind={len(record.indicators):2d} cues={len(record.cues):2d} "
            f"ocr_conf={meta.get('ocr_confidence')} ({elapsed:.2f}s)",
            flush=True,
        )

    _write_json(DEMO_RECORDS_PATH, enriched_records)
    print(f"[stage1] Wrote {len(enriched_records)} records -> {DEMO_RECORDS_PATH}", flush=True)

    # 2. Full 40-sample evaluation against held-out answer key (only eval/ touches answer_key.json)
    answer_key = json.loads(DEFAULT_ANSWER_KEY_PATH.read_text(encoding="utf-8"))
    lookup_service = LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False)
    eval_report = evaluate_predictions(records, answer_key, lookup_service=lookup_service)
    eval_report["generated_at"] = datetime.now(timezone.utc).isoformat()
    eval_report["dataset_breakdown"] = {
        "by_source_type": dict(Counter(r.source_type for r in records)),
        "by_language": dict(Counter(r.language for r in records)),
    }
    _write_json(EVAL_SUMMARY_PATH, eval_report)
    ch_m = eval_report["cluehunter"]["metrics"]
    base_m = eval_report["baseline_exact"]["metrics"]
    print(
        f"[stage1] 40-sample Eval -> ClueHunter P={ch_m['precision']:.4f} R={ch_m['recall']:.4f} F1={ch_m['f1']:.4f} "
        f"| Baseline P={base_m['precision']:.4f} R={base_m['recall']:.4f} F1={base_m['f1']:.4f}",
        flush=True,
    )

    # 3. Pre-computed live 8-step Hunt Traces for hero seeds
    print(f"[stage1] Running Hunt Agent on hero seeds: {HERO_HUNT_SEEDS}...", flush=True)
    demo_hunts: dict[str, Any] = {}
    for seed_id in HERO_HUNT_SEEDS:
        t0 = time.perf_counter()
        hunt = run_hunt(
            seed_id,
            records,
            client=client,
            lookup_service=lookup_service,
            use_cache=True,
        )
        elapsed = round(time.perf_counter() - t0, 3)
        payload = hunt.model_dump()
        payload["wall_clock_seconds"] = elapsed
        demo_hunts[seed_id] = payload
        print(
            f"  Hunt {seed_id}: steps={hunt.total_steps} stopped={hunt.stopped_reason} "
            f"campaign={hunt.linked_campaign_id} members={len(hunt.linked_member_ids)} "
            f"blocked={hunt.blocked_actions} ({elapsed:.2f}s)",
            flush=True,
        )
    _write_json(DEMO_HUNTS_PATH, demo_hunts)
    print(f"[stage1] Wrote {len(demo_hunts)} hunt traces -> {DEMO_HUNTS_PATH}", flush=True)

    # 4. Pre-cached 10-Indian-language warnings for CH-001 + English base warnings for all campaigns
    linking = link_records(records, lookup_service=lookup_service)
    warnings_payload: dict[str, Any] = {"generated_at": datetime.now(timezone.utc).isoformat(), "campaigns": {}}
    for camp in linking.campaigns:
        base_en = build_campaign_warning(
            campaign_id=camp.id,
            message_count=len(camp.message_ids),
            tactics=camp.dominant_tactics,
            confidence=camp.confidence,
        )
        camp_entry: dict[str, Any] = {
            "campaign_id": camp.id,
            "message_count": len(camp.message_ids),
            "confidence": camp.confidence,
            "possible": camp.possible,
            "tactics": camp.dominant_tactics,
            "translations": {"en-IN": base_en},
        }
        if camp.id == "CH-001":
            print("[stage1] Pre-translating CH-001 warning across all 10 Indian languages...", flush=True)
            for lang in INDIAN_LANGUAGES:
                t0 = time.perf_counter()
                tr = translate_campaign_warning(
                    base_en,
                    target_language=lang,
                    client=client,
                    use_cache=True,
                )
                elapsed = round(time.perf_counter() - t0, 3)
                camp_entry["translations"][lang] = tr["translated_text"]
                print(
                    f"  Translate CH-001 -> {lang}: {len(tr['translated_text'])} chars "
                    f"(cached={tr['cached']}, {elapsed:.2f}s)",
                    flush=True,
                )
        warnings_payload["campaigns"][camp.id] = camp_entry

    _write_json(DEMO_WARNINGS_PATH, warnings_payload)
    print(f"[stage1] Wrote campaign warnings -> {DEMO_WARNINGS_PATH}", flush=True)

    return records, {
        "extraction_timings": extraction_timings,
        "eval_report": eval_report,
    }


def _image_dimensions(path: Path) -> str:
    proc = subprocess.run(
        ["identify", "-format", "%wx%h", str(path)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def run_image_compression_benchmark(client: SarvamClient) -> list[dict[str, Any]]:
    """Measure Document AI OCR accuracy, confidence, and latency across progressive JPEG compression."""
    targets = [
        ("S-001", SAMPLES_DIR / "S-001.png", "hi-IN"),
        ("S-015", SAMPLES_DIR / "S-015.png", "ta-IN"),
    ]
    profiles = [
        ("original_png", None, None),
        ("1080px_q82_jpg", "1080x>", 82),
        ("720px_q65_jpg", "720x>", 65),
        ("500px_q40_jpg", "500x>", 40),
        ("360px_q20_jpg", "360x>", 20),
    ]

    print("[bench] Running Document AI image compression curve (S-001 Hindi & S-015 Tamil)...", flush=True)
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cluehunter_img_bench_") as tmpdir:
        tmp = Path(tmpdir)
        for sample_id, orig_path, lang in targets:
            baseline_text = ""
            baseline_inds: set[tuple[str, str]] = set()
            orig_bytes = orig_path.stat().st_size

            for profile_name, resize_spec, quality in profiles:
                if resize_spec is None:
                    test_path = orig_path
                else:
                    test_path = tmp / f"{sample_id}_{profile_name}.jpg"
                    cmd = [
                        "magick",
                        str(orig_path),
                        "-resize",
                        resize_spec,
                        "-strip",
                        "-quality",
                        str(quality),
                        str(test_path),
                    ]
                    subprocess.run(cmd, check=True, capture_output=True, timeout=15)

                size_bytes = test_path.stat().st_size
                dims = _image_dimensions(test_path)
                t0 = time.perf_counter()
                parsed = client.parse_document(test_path, language=lang, use_cache=True)
                elapsed = round(time.perf_counter() - t0, 3)

                text = parsed["text"]
                inds = {(i.type, i.value) for i in extract_indicators(text, test_mode=True)}
                if profile_name == "original_png":
                    baseline_text = text
                    baseline_inds = inds

                ind_recall = (
                    round(len(inds & baseline_inds) / len(baseline_inds), 4)
                    if baseline_inds
                    else 1.0
                )
                text_sim = round(difflib.SequenceMatcher(None, baseline_text, text).ratio(), 4)
                entry = {
                    "sample_id": sample_id,
                    "language": lang,
                    "profile": profile_name,
                    "dimensions": dims,
                    "size_kb": round(size_bytes / 1024.0, 1),
                    "size_pct_of_png": round((size_bytes / orig_bytes) * 100.0, 1),
                    "latency_s": elapsed,
                    "cached": bool(parsed.get("cached")),
                    "ocr_confidence": parsed.get("ocr_confidence"),
                    "indicators_found": sorted(f"{t}:{v}" for t, v in inds),
                    "indicator_recall_vs_png": ind_recall,
                    "text_similarity_vs_png": text_sim,
                }
                results.append(entry)
                print(
                    f"  {sample_id} {profile_name:<15} {dims:<9} {entry['size_kb']:5.1f} KB "
                    f"({entry['size_pct_of_png']:5.1f}%) lat={elapsed:4.2f}s conf={entry['ocr_confidence']} "
                    f"ind_rec={ind_recall:.2f} sim={text_sim:.3f}",
                    flush=True,
                )

    return results


def run_audio_codec_benchmark(client: SarvamClient) -> list[dict[str, Any]]:
    """Measure Saaras v4 latency, mutagen duration probing, and indicator accuracy across WAV/MP3/OGG."""
    src_wav = SAMPLES_DIR / "S-032.wav"
    orig_size = src_wav.stat().st_size
    expected_phone = "+910000000051"

    print("[bench] Running Saaras v4 audio codec curve (S-032 Hindi 20.2s)...", flush=True)
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cluehunter_aud_bench_") as tmpdir:
        tmp = Path(tmpdir)
        variants = [
            ("wav_pcm_16khz", src_wav, None),
            (
                "mp3_32kbps",
                tmp / "S-032_32k.mp3",
                ["ffmpeg", "-y", "-v", "error", "-i", str(src_wav), "-ac", "1", "-ar", "16000", "-b:a", "32k", str(tmp / "S-032_32k.mp3")],
            ),
            (
                "ogg_opus_24kbps",
                tmp / "S-032_24k.ogg",
                ["ffmpeg", "-y", "-v", "error", "-i", str(src_wav), "-ac", "1", "-c:a", "libopus", "-b:a", "24k", str(tmp / "S-032_24k.ogg")],
            ),
        ]

        for codec_name, audio_path, ffmpeg_cmd in variants:
            if ffmpeg_cmd is not None:
                subprocess.run(ffmpeg_cmd, check=True, capture_output=True, timeout=20)

            size_bytes = audio_path.stat().st_size
            probed_dur = probe_audio_duration_seconds(audio_path)
            t0 = time.perf_counter()
            stt = client.transcribe_audio(audio_path, language_code="hi-IN", use_cache=True)
            elapsed = round(time.perf_counter() - t0, 3)

            transcript = stt["transcript"]
            inds = extract_indicators(transcript, test_mode=True)
            phones = [i.value for i in inds if i.type == "phone"]
            entry = {
                "sample_id": "S-032",
                "codec": codec_name,
                "size_kb": round(size_bytes / 1024.0, 1),
                "size_pct_of_wav": round((size_bytes / orig_size) * 100.0, 1),
                "probed_duration_s": round(probed_dur, 2) if probed_dur is not None else None,
                "latency_s": elapsed,
                "cached": bool(stt.get("cached")),
                "expected_phone_extracted": expected_phone in phones,
                "extracted_phones": phones,
                "transcript_chars": len(transcript),
                "transcript_preview": transcript[:140],
            }
            results.append(entry)
            print(
                f"  {codec_name:<16} {entry['size_kb']:5.1f} KB ({entry['size_pct_of_wav']:5.1f}%) "
                f"dur={entry['probed_duration_s']}s lat={elapsed:4.2f}s phone_ok={entry['expected_phone_extracted']}",
                flush=True,
            )

    return results


def run_reasoning_effort_benchmark(
    client: SarvamClient, records_by_id: dict[str, MessageRecord]
) -> list[dict[str, Any]]:
    """Measure uncached Sarvam-105B latency, token budget, and cue quality: reasoning_effort='none' vs 'low'."""
    print(f"[bench] Running Sarvam-105B reasoning_effort='none' vs 'low' on {REASONING_BENCH_SEEDS}...", flush=True)
    results: list[dict[str, Any]] = []

    for sample_id in REASONING_BENCH_SEEDS:
        rec = records_by_id[sample_id]
        safe_fenced = sanitize_for_prompt_fence(rec.text)
        messages = [
            {"role": "system", "content": CUE_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Extract social-engineering cues from this untrusted message. "
                    "Return ONLY JSON.\n\n"
                    "<UNTRUSTED_SCAM_MESSAGE>\n"
                    f"{safe_fenced}\n"
                    "</UNTRUSTED_SCAM_MESSAGE>"
                ),
            },
        ]

        row: dict[str, Any] = {
            "sample_id": sample_id,
            "source_type": rec.source_type,
            "language": rec.language,
            "modes": {},
        }
        for effort in ("none", "low"):
            t0 = time.perf_counter()
            completion = client.chat_completion(
                messages,
                model="sarvam-105b",
                temperature=0.1,
                max_tokens=4096,
                reasoning_effort=effort,
                use_cache=False,  # uncached live timing on these 5 samples for fair A/B measurement
            )
            elapsed = round(time.perf_counter() - t0, 3)
            raw_content = completion.get("content") or ""
            usage = completion.get("usage") or {}
            comp_details = usage.get("completion_tokens_details") or {}
            reasoning_tokens = comp_details.get("reasoning_tokens", 0)

            valid_json = True
            raw_cue_count = 0
            verified_types: list[str] = []
            try:
                parsed = _parse_cue_response(raw_content)
                raw_cue_count = len(parsed.cues)
                verified = verify_and_filter_cues(rec.text, parsed.cues)
                verified_types = sorted({c.type for c in verified})
                verified_count = len(verified)
            except Exception:
                valid_json = False
                verified_count = 0

            row["modes"][effort] = {
                "latency_s": elapsed,
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "reasoning_tokens": reasoning_tokens,
                "finish_reason": completion.get("finish_reason"),
                "valid_json": valid_json,
                "raw_cues": raw_cue_count,
                "verified_cues": verified_count,
                "verified_types": verified_types,
            }
            print(
                f"  {sample_id} effort={effort:<4} lat={elapsed:5.2f}s "
                f"comp_tok={usage.get('completion_tokens')} reas_tok={reasoning_tokens} "
                f"cues={verified_count}/{raw_cue_count} {verified_types}",
                flush=True,
            )
        results.append(row)

    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m eval.benchmark",
        description="Build 40-sample live demo cache and run ClueHunter latency/compression/codec benchmarks.",
    )
    parser.add_argument("--all", action="store_true", help="Run both demo cache build and stress benchmarks.")
    parser.add_argument("--build-demo-cache", action="store_true", help="Build 40-sample demo JSON artifacts.")
    parser.add_argument("--run-benchmarks", action="store_true", help="Run compression, codec, and reasoning benchmarks.")
    args = parser.parse_args(argv)

    run_demo = args.all or args.build_demo_cache
    run_bench = args.all or args.run_benchmarks
    if not (run_demo or run_bench):
        parser.print_help()
        return 1

    with SarvamClient() as client:
        records: list[MessageRecord] = []
        if run_demo:
            records, _ = build_demo_cache(client)

        if run_bench:
            if not records:
                if not DEMO_RECORDS_PATH.is_file():
                    print(f"error: {DEMO_RECORDS_PATH} missing; run --build-demo-cache first", file=sys.stderr)
                    return 1
                raw = json.loads(DEMO_RECORDS_PATH.read_text(encoding="utf-8"))
                records = [MessageRecord.model_validate(item) for item in raw]

            records_by_id = {r.id: r for r in records}
            summary = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "image_compression_curve": run_image_compression_benchmark(client),
                "audio_codec_curve": run_audio_codec_benchmark(client),
                "reasoning_effort_comparison": run_reasoning_effort_benchmark(client, records_by_id),
            }
            _write_json(BENCHMARK_SUMMARY_PATH, summary)
            print(f"[bench] Wrote benchmark summary -> {BENCHMARK_SUMMARY_PATH}", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
