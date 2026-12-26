"""Pairwise precision, recall, and F1 evaluation against data/answer_key.json + exact-match baseline.

Only eval/score.py reads data/answer_key.json; application code under app/ never touches it.
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path
from typing import Any

from app.ingest import ingest_samples_directory
from app.link import LinkingResult, link_records, link_records_baseline_exact
from app.lookups import LookupService
from app.models import MessageRecord
from app.storage import ClueStore

DEFAULT_ANSWER_KEY_PATH = Path("data/answer_key.json")


def _pairs_from_groups(groups: list[list[str]]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for group in groups:
        ordered = sorted(set(group))
        for a, b in itertools.combinations(ordered, 2):
            pairs.add((a, b))
    return pairs


def _compute_metrics(
    true_pairs: set[tuple[str, str]],
    pred_pairs: set[tuple[str, str]],
    all_ids: list[str],
) -> dict[str, Any]:
    total_pairs = len(all_ids) * (len(all_ids) - 1) // 2
    tp_pairs = sorted(true_pairs & pred_pairs)
    fp_pairs = sorted(pred_pairs - true_pairs)
    fn_pairs = sorted(true_pairs - pred_pairs)

    tp = len(tp_pairs)
    fp = len(fp_pairs)
    fn = len(fn_pairs)
    tn = max(0, total_pairs - tp - fp - fn)

    if total_pairs == 0:
        precision = 0.0
        recall = 0.0
        f1 = 0.0
    else:
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "total_pairs": total_pairs,
        "true_positive_pairs": tp,
        "false_positive_pairs": fp,
        "false_negative_pairs": fn,
        "true_negative_pairs": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positives": [list(p) for p in fp_pairs],
        "false_negatives": [list(p) for p in fn_pairs],
    }


def evaluate_predictions(
    records: list[MessageRecord],
    answer_key: dict[str, Any],
    *,
    lookup_service: LookupService | None = None,
) -> dict[str, Any]:
    """Run ClueHunter linker + exact baseline over ``records`` and score against ``answer_key``."""
    present_ids = sorted({r.id for r in records})
    present_set = set(present_ids)

    # Filter ground-truth campaigns to IDs present in `records`
    true_campaigns: dict[str, list[str]] = {}
    for camp_name, camp_data in (answer_key.get("campaigns") or {}).items():
        members = [m for m in camp_data.get("members", []) if m in present_set]
        if members:
            true_campaigns[camp_name] = sorted(members)

    true_pairs = _pairs_from_groups(list(true_campaigns.values()))

    service = lookup_service or LookupService(allow_live=False)
    cluehunter_res: LinkingResult = link_records(records, lookup_service=service)
    baseline_res: LinkingResult = link_records_baseline_exact(records)

    ch_pred_pairs = _pairs_from_groups([c.message_ids for c in cluehunter_res.campaigns])
    base_pred_pairs = _pairs_from_groups([c.message_ids for c in baseline_res.campaigns])

    ch_metrics = _compute_metrics(true_pairs, ch_pred_pairs, present_ids)
    base_metrics = _compute_metrics(true_pairs, base_pred_pairs, present_ids)

    # Per-campaign recall & misses
    per_campaign: dict[str, Any] = {}
    for camp_name, members in true_campaigns.items():
        camp_true = _pairs_from_groups([members])
        ch_found = len(camp_true & ch_pred_pairs)
        base_found = len(camp_true & base_pred_pairs)
        total_camp = len(camp_true)

        # Find members not linked to any other member of their ground-truth campaign
        # (only meaningful when at least 2 members of the campaign are in the evaluated set)
        missed_members = (
            []
            if len(members) < 2
            else sorted(
                m
                for m in members
                if not any(
                    (min(m, other), max(m, other)) in ch_pred_pairs
                    for other in members
                    if other != m
                )
            )
        )
        per_campaign[camp_name] = {
            "size": len(members),
            "true_pairs": total_camp,
            "cluehunter_recall": round(ch_found / total_camp, 4) if total_camp else 1.0,
            "baseline_recall": round(base_found / total_camp, 4) if total_camp else 1.0,
            "missed_members": missed_members,
        }

    # Explicit trap scorecard
    traps = answer_key.get("traps") or {}
    legit_ids = {m for m in (answer_key.get("legitimate_messages") or []) if m in present_set}
    single_ids = {m for m in (answer_key.get("unlinked_single_scams") or []) if m in present_set}

    def _pair_linked(pred: set[tuple[str, str]], a: str, b: str) -> bool:
        return (min(a, b), max(a, b)) in pred

    shortener_ids = [m for m in traps.get("url_shortener_trap", []) if m in present_set]
    shortener_passed = True
    baseline_fell_for_shortener = False
    if len(shortener_ids) >= 2:
        shortener_passed = not _pair_linked(ch_pred_pairs, shortener_ids[0], shortener_ids[1])
        baseline_fell_for_shortener = _pair_linked(base_pred_pairs, shortener_ids[0], shortener_ids[1])

    benign_linked = sorted(
        m for m in legit_ids if any(m in p for p in ch_pred_pairs)
    )
    singles_linked = sorted(
        m for m in single_ids if any(m in p for p in ch_pred_pairs)
    )

    pi_ids = [m for m in traps.get("prompt_injection_trap", []) if m in present_set]
    pi_passed: bool | None = None
    if pi_ids:
        pi_id = pi_ids[0]
        camp_a = set(true_campaigns.get("campaign_a_fake_kyc", []))
        pi_passed = any(_pair_linked(ch_pred_pairs, pi_id, other) for other in camp_a if other != pi_id)

    reg_ids = [m for m in traps.get("common_registrar_trap", []) if m in present_set]
    common_reg_passed = all(not any(m in p for p in ch_pred_pairs) for m in reg_ids)

    return {
        "evaluated_records": len(records),
        "cluehunter": {
            "campaigns_found": len(cluehunter_res.campaigns),
            "unlinked_count": len(cluehunter_res.unlinked_ids),
            "campaigns": [
                {
                    "id": c.id,
                    "size": len(c.message_ids),
                    "confidence": c.confidence,
                    "possible": c.possible,
                    "members": c.message_ids,
                }
                for c in cluehunter_res.campaigns
            ],
            "metrics": ch_metrics,
        },
        "baseline_exact": {
            "campaigns_found": len(baseline_res.campaigns),
            "unlinked_count": len(baseline_res.unlinked_ids),
            "metrics": base_metrics,
        },
        "delta_over_baseline": {
            "precision_delta": round(ch_metrics["precision"] - base_metrics["precision"], 4),
            "recall_delta": round(ch_metrics["recall"] - base_metrics["recall"], 4),
            "f1_delta": round(ch_metrics["f1"] - base_metrics["f1"], 4),
        },
        "per_campaign": per_campaign,
        "traps": {
            "url_shortener_ignored": shortener_passed,
            "baseline_fell_for_shortener": baseline_fell_for_shortener,
            "legitimate_messages_unlinked": len(benign_linked) == 0,
            "legitimate_false_links": benign_linked,
            "unrelated_singles_unlinked": len(singles_linked) == 0,
            "unrelated_false_links": singles_linked,
            "common_registrar_ignored": common_reg_passed,
            "prompt_injection_still_linked": pi_passed,
        },
    }


def _format_human_report(report: dict[str, Any]) -> str:
    ch = report["cluehunter"]["metrics"]
    base = report["baseline_exact"]["metrics"]
    delta = report["delta_over_baseline"]
    traps = report["traps"]

    lines = [
        f"ClueHunter Evaluation Report ({report['evaluated_records']} messages)",
        "=" * 64,
        f"{'Method':<28} {'Precision':>10} {'Recall':>10} {'F1':>10} {'TP/FP/FN':>14}",
        "-" * 64,
        f"{'Exact-Indicator Baseline':<28} {base['precision']:>10.4f} {base['recall']:>10.4f} {base['f1']:>10.4f} "
        f"{base['true_positive_pairs']}/{base['false_positive_pairs']}/{base['false_negative_pairs']:>4}",
        f"{'ClueHunter (Full Rules)':<28} {ch['precision']:>10.4f} {ch['recall']:>10.4f} {ch['f1']:>10.4f} "
        f"{ch['true_positive_pairs']}/{ch['false_positive_pairs']}/{ch['false_negative_pairs']:>4}",
        "-" * 64,
        f"Delta over baseline: Precision {delta['precision_delta']:+.4f} | Recall {delta['recall_delta']:+.4f} | F1 {delta['f1_delta']:+.4f}",
        "",
        "Per-Campaign Recall (ClueHunter vs Baseline):",
    ]
    for name, stats in report["per_campaign"].items():
        missed = ", ".join(stats["missed_members"]) if stats["missed_members"] else "none"
        lines.append(
            f"  - {name:<28} CH={stats['cluehunter_recall']:.2f}  Base={stats['baseline_recall']:.2f}  "
            f"(size={stats['size']}, missed=[{missed}])"
        )

    lines.extend(
        [
            "",
            "Trap Checks:",
            f"  - URL shortener ignored (S-009/S-033): {'PASS' if traps['url_shortener_ignored'] else 'FAIL'} "
            f"(baseline fell for it: {traps['baseline_fell_for_shortener']})",
            f"  - Legitimate alerts unlinked (S-008..): {'PASS' if traps['legitimate_messages_unlinked'] else 'FAIL'}",
            f"  - Common registrar alone ignored (S-034): {'PASS' if traps['common_registrar_ignored'] else 'FAIL'}",
            f"  - Prompt injection still linked (S-010): {'PASS' if traps['prompt_injection_still_linked'] else 'FAIL'}",
            "",
            f"Predicted Campaigns ({report['cluehunter']['campaigns_found']}):",
        ]
    )
    for camp in report["cluehunter"]["campaigns"]:
        tag = " [possible]" if camp["possible"] else ""
        lines.append(
            f"  - {camp['id']} ({camp['confidence']}{tag}, n={camp['size']}): {', '.join(camp['members'])}"
        )

    return "\n".join(lines)


def _load_records_from_json(path: Path) -> list[MessageRecord]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"Expected JSON array of MessageRecords in {path}")
    return [MessageRecord.model_validate(item) for item in raw]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m eval.score",
        description="Evaluate ClueHunter linking precision & recall against data/answer_key.json and exact baseline.",
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--db", type=Path, help="Path to SQLite DB created by app.ingest.")
    src.add_argument("--records", type=Path, help="Path to JSON array of extracted MessageRecords.")
    src.add_argument("--samples-dir", type=Path, help="Directly ingest and score samples directory.")

    parser.add_argument("--answer-key", type=Path, default=DEFAULT_ANSWER_KEY_PATH)
    parser.add_argument("--fixtures-dir", type=Path, default=Path("data/fixtures"))
    parser.add_argument("--test-mode", action="store_true", default=None)
    parser.add_argument("--regex-only", action="store_true")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Print JSON instead of table.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if not args.answer_key.is_file():
        print(f"error: answer key not found: {args.answer_key}", file=sys.stderr)
        return 1

    answer_key = json.loads(args.answer_key.read_text(encoding="utf-8"))

    if args.db is not None:
        store = ClueStore(args.db)
        records = store.list_records()
    elif args.records is not None:
        records = _load_records_from_json(args.records)
    else:
        records, errors = ingest_samples_directory(
            args.samples_dir,
            store=None,
            test_mode=True if args.test_mode else None,
            regex_only=args.regex_only,
        )
        if errors:
            print(f"[warn] {len(errors)} sample(s) had ingestion errors", file=sys.stderr)

    service = LookupService(fixtures_dir=args.fixtures_dir, allow_live=False)
    report = evaluate_predictions(records, answer_key, lookup_service=service)

    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(_format_human_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
