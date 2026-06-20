#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Read all CSV files in a directory and create filtered outputs
containing only rows where the DID/PID has a response.

Features:
- Reads all .csv files from an input directory
- Keeps only selected response types (default: positive)
- Removes DID bytes from the payload before creating A, B, C, D... columns
- Adds value_hex (payload after DID removal)
- Adds value_dec for payloads up to 8 bytes (if valid)
- Writes two outputs:
  1) detailed CSV with every kept row
  2) grouped CSV with the latest row per (ecu_header, did)

Usage:
  python extract_positive_dids_v2.py --input-dir .
  python extract_positive_dids_v2.py --input-dir ./scans --output-prefix deepal_filtered
  python extract_positive_dids_v2.py --input-dir ./scans --types positive,negative --recursive
"""

import argparse
import csv
import re
from pathlib import Path
from typing import Dict, Iterable, List

HEX_RE = re.compile(r"[0-9A-Fa-f]{2}")


def parse_args():
    p = argparse.ArgumentParser(
        description="Extract responding DID/PID rows and add byte/value columns."
    )
    p.add_argument("--input-dir", required=True, help="Directory containing input .csv files")
    p.add_argument(
        "--output-prefix",
        default="responses_only",
        help="Prefix for output CSV files"
    )
    p.add_argument(
        "--types",
        default="positive",
        help="Comma-separated response_type values to keep"
    )
    p.add_argument(
        "--recursive",
        action="store_true",
        help="Search CSV files recursively"
    )
    return p.parse_args()


def find_csv_files(input_dir: Path, recursive: bool):
    pattern = "**/*.csv" if recursive else "*.csv"
    return sorted(p for p in input_dir.glob(pattern) if p.is_file())

def rows_from_csv(path: Path) -> Iterable[Dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            yield row


def clean_hex_pairs(text: str):
    if not text:
        return []
    return HEX_RE.findall(text)


def choose_payload(row: Dict[str, str]) -> str:
    """
    Prefer response_data because it is usually cleaner than response_raw.
    Fallback to response_raw if needed.
    """
    response_data = (row.get("response_data") or "").strip()
    response_raw = (row.get("response_raw") or "").strip()
    return response_data if response_data else response_raw


def strip_did_from_payload(byte_pairs: List[str], did_value: str) -> List[str]:
    """
    Remove DID bytes from the beginning of the payload if present.

    Example:
        did = "F27E"
        payload bytes = ["F2", "7E", "01", "63", "69"]
        returns ["01", "63", "69"]
    """
    if not did_value:
        return byte_pairs

    did_hex = "".join(ch for ch in did_value.upper() if ch in "0123456789ABCDEF")
    if len(did_hex) < 4:
        return byte_pairs

    did_pairs = [did_hex[i:i+2] for i in range(0, len(did_hex), 2)]

    if len(byte_pairs) >= len(did_pairs) and [b.upper() for b in byte_pairs[:len(did_pairs)]] == did_pairs:
        return byte_pairs[len(did_pairs):]

    return byte_pairs


def excel_style_col(index: int) -> str:
    """
    Convert 0 -> A, 1 -> B, ..., 25 -> Z, 26 -> AA ...
    """
    index += 1
    result = ""
    while index > 0:
        index, rem = divmod(index - 1, 26)
        result = chr(65 + rem) + result
    return result


def to_byte_columns(byte_pairs: List[str]) -> Dict[str, str]:
    cols = {}
    for idx, b in enumerate(byte_pairs):
        cols[excel_style_col(idx)] = b.upper()
    return cols


def safe_int_from_hex(hex_string: str) -> str:
    """
    Convert hex payload to decimal only if reasonably small.
    Skip very long multi-frame payloads.
    """
    if not hex_string:
        return ""
    if len(hex_string) > 16:  # > 8 bytes
        return ""
    try:
        return str(int(hex_string, 16))
    except Exception:
        return ""


def ts_key(ts: str) -> str:
    return ts or ""


def main():
    args = parse_args()
    input_dir = Path(args.input_dir)
    keep_types = {x.strip().lower() for x in args.types.split(",") if x.strip()}

    if not input_dir.exists() or not input_dir.is_dir():
        raise SystemExit(f"Input directory does not exist or is not a directory: {input_dir}")

    csv_files = find_csv_files(input_dir, args.recursive)
    if not csv_files:
        raise SystemExit(f"No CSV files found in: {input_dir}")

    detailed_rows = []
    latest_by_key = {}
    max_bytes = 0

    preferred_columns = [
        "timestamp",
        "ecu_header",
        "service",
        "did",
        "response_type",
        "negative_code",
        "response_data",
        "response_raw",
        "attempts",
    ]

    for csv_file in csv_files:
        for row in rows_from_csv(csv_file):
            response_type = (row.get("response_type") or "").strip().lower()
            if response_type not in keep_types:
                continue

            payload = choose_payload(row)
            byte_pairs = clean_hex_pairs(payload)

            # Remove DID bytes from the beginning of the payload
            byte_pairs = strip_did_from_payload(byte_pairs, row.get("did", ""))

            max_bytes = max(max_bytes, len(byte_pairs))

            value_hex = "".join(byte_pairs).upper()
            value_dec = safe_int_from_hex(value_hex)

            out_row = {k: row.get(k, "") for k in preferred_columns}
            out_row["source_file"] = csv_file.name
            out_row["value_hex"] = value_hex
            out_row["value_dec"] = value_dec
            out_row.update(to_byte_columns(byte_pairs))

            detailed_rows.append(out_row)

            key = (out_row.get("ecu_header", ""), out_row.get("did", ""))
            prev = latest_by_key.get(key)
            if prev is None or ts_key(out_row.get("timestamp", "")) >= ts_key(prev.get("timestamp", "")):
                latest_by_key[key] = out_row

    byte_headers = [excel_style_col(i) for i in range(max_bytes)]
    final_header = preferred_columns + ["source_file", "value_hex", "value_dec"] + byte_headers

    
    prefix = args.output_prefix.replace(".csv", "").strip()

    import os

    detailed_output = os.path.join(os.getcwd(), f"{prefix}_detailed.csv")
    grouped_output = os.path.join(os.getcwd(), f"{prefix}_latest_by_did.csv")

    with open(detailed_output, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=final_header, extrasaction="ignore")
        writer.writeheader()
        for row in detailed_rows:
            writer.writerow(row)

    grouped_rows = sorted(
        latest_by_key.values(),
        key=lambda r: (r.get("ecu_header", ""), r.get("did", ""))
    )

    with open(grouped_output, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=final_header, extrasaction="ignore")
        writer.writeheader()
        for row in grouped_rows:
            writer.writerow(row)

    print(f"Detailed output: {detailed_output}")
    print(f"Grouped output : {grouped_output}")
    print(f"Input CSV files : {len(csv_files)}")
    print(f"Kept rows       : {len(detailed_rows)}")
    print(f"Unique DID keys : {len(grouped_rows)}")


if __name__ == "__main__":
    main()