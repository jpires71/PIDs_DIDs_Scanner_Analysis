#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Deepal UDS Scanner - Safe Discovery Version (fixed + automatic session)

What this script does:
- Uses one header per run
- Enters UDS extended session automatically (10 03)
- Sends keep-alive automatically during long scans (3E 00)
- Retries on NO DATA / timeout
- Writes one CSV/LOG/SUMMARY per header and tested DID range(s)
- Supports optional TX/RX debug output

Recommended header order:
1) 7A1  -> BMS / HV battery
2) 7E0  -> powertrain candidate
3) 7E4  -> secondary powertrain candidate
4) 731  -> module-specific candidate
5) 744  -> another likely candidate

Examples:
  python deepal_uds_scanner_safe_fixed.py --header 7A1
  python deepal_uds_scanner_safe_fixed.py --header 7E4 --start 0x2000 --end 0x2040 --debug
  python deepal_uds_scanner_safe_fixed.py --header 731 --start 0x4000 --end 0x4040 --keepalive-every 10
  python deepal_uds_scanner_safe_fixed.py --header 744 --port COM5 --filter 7A9
"""

import argparse
import csv
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional, Tuple

import serial
import serial.tools.list_ports

DEFAULT_COM_PORT = "COM4"
BAUDRATE = 38400
SERIAL_TIMEOUT = 1.0
INTER_CMD_SLEEP = 0.02
RESPONSE_TIMEOUT = 1.2
INIT_TIMEOUT = 4.0

SERVICE_HEX = "22"
PROBE_DID = 0xF190
CHECKPOINT_INTERVAL = 20
DEFAULT_KEEPALIVE_EVERY = 12
DEFAULT_RETRIES = 2
SESSION_CMD = "1003"
KEEPALIVE_CMD = "3E00"

DEFAULT_DID_RANGES = [
    (0xF200, 0xF240),
    (0xF200, 0xF300),
]

HEADER_RANGE_HINTS = {
    "7A1": [(0xF200, 0xF240), (0xF200, 0xF300), (0xF300, 0xF380), (0xF100, 0xF200)],
    "7E0": [(0xF200, 0xF240), (0xF200, 0xF300), (0x2000, 0x2040)],
    "7E4": [(0xF200, 0xF240), (0xF200, 0xF300), (0x2000, 0x2040)],
    "731": [(0x2000, 0x2040), (0x2100, 0x2140), (0x4000, 0x4040)],
    "744": [(0x2000, 0x2040), (0x2100, 0x2140), (0x4000, 0x4040)],
}


@dataclass
class ScanResult:
    timestamp: str
    ecu_header: str
    service: str
    did: str
    response_raw: str
    response_type: str
    response_data: str
    negative_code: str
    attempts: int


class Logger:
    def __init__(self, log_file: str):
        self.fp = open(log_file, "w", encoding="utf-8")

    def log(self, msg: str, level: str = "INFO"):
        line = f"[{time.strftime('%H:%M:%S')}] [{level}] {msg}"
        print(line, flush=True)
        self.fp.write(line + "\n")
        self.fp.flush()

    def close(self):
        try:
            self.fp.close()
        except Exception:
            pass


class CheckpointManager:
    def __init__(self, path: str):
        self.path = path

    def save(self, state: dict):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)

    def load(self) -> Optional[dict]:
        if not os.path.exists(self.path):
            return None
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def clear(self):
        if os.path.exists(self.path):
            os.remove(self.path)


def list_serial_ports() -> List[str]:
    return [p.device for p in serial.tools.list_ports.comports()]


def open_serial(port: str) -> serial.Serial:
    ser = serial.Serial(port, BAUDRATE, timeout=SERIAL_TIMEOUT)
    time.sleep(2)
    return ser


def send_cmd(ser: serial.Serial, cmd: str, timeout: float = RESPONSE_TIMEOUT, debug: bool = False) -> str:
    try:
        ser.reset_input_buffer()
        ser.reset_output_buffer()
    except Exception:
        pass

    if debug:
        print(f"[DEBUG] TX: {cmd}")

    try:
        ser.write((cmd + "\r").encode("ascii"))
    except Exception as e:
        return f"ERROR:WRITE:{e}"

    chunks = []
    start = time.time()
    while True:
        if time.time() - start > timeout:
            break
        waiting = ser.in_waiting
        if waiting > 0:
            try:
                data = ser.read(waiting).decode(errors="ignore")
                chunks.append(data)
                if ">" in data:
                    break
            except Exception as e:
                return f"ERROR:READ:{e}"
        else:
            time.sleep(0.005)

    raw = "".join(chunks).replace("\r", " ").replace("\n", " ").replace(">", " ").strip()
    if not raw:
        raw = "TIMEOUT"

    if debug:
        print(f"[DEBUG] RX: {raw}")

    return raw


def clean_hex(s: str) -> str:
    return "".join(ch for ch in s.upper() if ch in "0123456789ABCDEF")


def classify_response(response: str, service_hex: str) -> Tuple[str, str, str]:
    if not response or response == "TIMEOUT":
        return ("timeout", "", "")
    if response.startswith("ERROR:"):
        return ("error", response, "")

    raw = clean_hex(response)
    if not raw:
        return ("unknown", "", "")

    if "NO DATA" in response.upper():
        return ("nodata", "", "")

    positive_sid = f"{(int(service_hex, 16) + 0x40):02X}"  # 22 -> 62
    idx = raw.find(positive_sid)
    if idx != -1:
        return ("positive", raw[idx + 2:], "")

    idx = raw.find("7F")
    if idx != -1 and len(raw) >= idx + 6:
        return ("negative", "", raw[idx + 4: idx + 6])

    return ("unknown", raw, "")


def elm_init(ser: serial.Serial, logger: Logger, debug: bool = False) -> bool:
    logger.log("Initializing adapter...")
    cmds = [
        ("ATZ", "Reset"),
        ("ATE0", "Echo off"),
        ("ATL0", "Linefeeds off"),
        ("ATS0", "Spaces off"),
        ("ATH1", "Headers on"),
        ("ATSP6", "ISO 15765-4 CAN 11bit/500k"),
        ("ATAT1", "Adaptive timing"),
        ("ATST10", "Timeout setup"),
    ]
    for cmd, desc in cmds:
        r = send_cmd(ser, cmd, timeout=INIT_TIMEOUT if cmd == "ATZ" else RESPONSE_TIMEOUT, debug=debug)
        logger.log(f"{desc}: {cmd} -> {r}")
        time.sleep(0.1)

    r = send_cmd(ser, "ATI", timeout=2.0, debug=debug)
    logger.log(f"Adapter ID: {r}")
    return not str(r).startswith("ERROR:")


def set_header(ser: serial.Serial, logger: Logger, header: str, response_filter: Optional[str] = None, debug: bool = False):
    logger.log(f"Set header {header} -> {send_cmd(ser, 'ATSH' + header, debug=debug)}")
    if response_filter:
        logger.log(f"Set response filter {response_filter} -> {send_cmd(ser, 'ATCRA' + response_filter, debug=debug)}")


def enter_session(ser: serial.Serial, logger: Logger, debug: bool = False) -> str:
    r = send_cmd(ser, SESSION_CMD, timeout=RESPONSE_TIMEOUT, debug=debug)
    logger.log(f"Enter session {SESSION_CMD} -> {r}")
    return r


def keep_alive(ser: serial.Serial, logger: Optional[Logger] = None, debug: bool = False) -> str:
    r = send_cmd(ser, KEEPALIVE_CMD, timeout=RESPONSE_TIMEOUT, debug=debug)
    if logger:
        logger.log(f"Keep-alive {KEEPALIVE_CMD} -> {r}")
    return r


def probe_ecu(ser: serial.Serial, logger: Logger, header: str, response_filter: Optional[str] = None, debug: bool = False) -> bool:
    set_header(ser, logger, header, response_filter, debug=debug)
    enter_session(ser, logger, debug=debug)
    keep_alive(ser, logger, debug=debug)

    probe_cmd = f"{SERVICE_HEX}{PROBE_DID:04X}"
    resp = send_cmd(ser, probe_cmd, timeout=RESPONSE_TIMEOUT, debug=debug)
    resp_type, _, _ = classify_response(resp, SERVICE_HEX)
    logger.log(f"Probe {header} with {probe_cmd} -> {resp_type} / {resp}")
    return resp_type == "positive"


def scan_did(ser: serial.Serial, did: int, header: str, retries: int = DEFAULT_RETRIES, debug: bool = False) -> ScanResult:
    cmd = f"{SERVICE_HEX}{did:04X}"
    last_response = "TIMEOUT"
    last_type, last_data, last_neg = ("timeout", "", "")
    attempt = 0

    for attempt in range(1, retries + 2):
        response = send_cmd(ser, cmd, timeout=RESPONSE_TIMEOUT, debug=debug)
        rtype, rdata, rneg = classify_response(response, SERVICE_HEX)
        last_response = response
        last_type, last_data, last_neg = rtype, rdata, rneg
        if rtype not in ("timeout", "nodata"):
            break

    return ScanResult(
        timestamp=datetime.now().isoformat(timespec="milliseconds"),
        ecu_header=header,
        service=SERVICE_HEX,
        did=f"{did:04X}",
        response_raw=last_response,
        response_type=last_type,
        response_data=last_data,
        negative_code=last_neg,
        attempts=attempt,
    )


def print_progress(current: int, total: int, prefix: str = ""):
    pct = (100.0 * current / total) if total else 0.0
    bars = int(pct // 2)
    bar = "#" * bars + "-" * (50 - bars)
    print(f"\\r{prefix} |{bar}| {pct:5.1f}% ({current}/{total})", end="", flush=True)


def parse_int_auto(s: str) -> int:
    return int(s, 0)


def choose_ranges_for_header(header: str, start: Optional[int], end: Optional[int]):
    if start is not None and end is not None:
        return [(start, end)]
    return HEADER_RANGE_HINTS.get(header.upper(), DEFAULT_DID_RANGES)


def format_ranges_for_filename(ranges: List[Tuple[int, int]]) -> str:
    parts = []
    for start, end in ranges:
        parts.append(f"{start:04X}-{end-1:04X}")
    return "_".join(parts)


def parse_args():
    p = argparse.ArgumentParser(description="Safe read-only UDS DID scanner (fixed + automatic session)")
    p.add_argument("--header", required=True, help="CAN request header, e.g. 7A1 / 7E0 / 7E4 / 731 / 744")
    p.add_argument("--port", default=DEFAULT_COM_PORT, help="Serial COM port, e.g. COM4")
    p.add_argument("--filter", default=None, help="Optional response CAN filter, e.g. 7A9")
    p.add_argument("--start", type=parse_int_auto, default=None, help="Optional DID start, e.g. 0xF200")
    p.add_argument("--end", type=parse_int_auto, default=None, help="Optional DID end (exclusive), e.g. 0xF300")
    p.add_argument("--no-resume", action="store_true", help="Ignore checkpoint file")
    p.add_argument("--debug", action="store_true", help="Print TX/RX commands for troubleshooting")
    p.add_argument("--keepalive-every", type=int, default=DEFAULT_KEEPALIVE_EVERY, help="Send 3E00 every N DIDs")
    p.add_argument("--retries", type=int, default=DEFAULT_RETRIES, help="Retries per DID on timeout/NO DATA")
    return p.parse_args()


def main():
    args = parse_args()
    print("SCRIPT PATH:", os.path.abspath(__file__))
    print("ARGV:", sys.argv)
    print("HEADER RECEIVED:", args.header)

    header = args.header.upper()
    port = args.port
    response_filter = args.filter.upper() if args.filter else None
    did_ranges = choose_ranges_for_header(header, args.start, args.end)
    range_str = format_ranges_for_filename(did_ranges)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_csv = f"deepal_safe_scan_{header}_{range_str}_{ts}.csv"
    out_log = f"deepal_safe_scan_{header}_{range_str}_{ts}.log"
    out_summary = f"deepal_safe_scan_{header}_{range_str}_{ts}_summary.json"
    checkpoint_file = f"deepal_safe_scan_{header}_{range_str}_checkpoint.json"

    print("HEADER NORMALIZED:", header)
    print("OUT_CSV:", out_csv)
    print("OUT_LOG:", out_log)
    print("OUT_SUMMARY:", out_summary)

    logger = Logger(out_log)
    checkpoint = CheckpointManager(checkpoint_file)

    if port is None or str(port).lower() == "none":
        ports = list_serial_ports()
        if not ports:
            print("No COM ports found.")
            sys.exit(1)
        port = ports[0]

    logger.log(f"Port={port} Baud={BAUDRATE}")
    logger.log(f"Header={header}")
    logger.log(f"Response filter={response_filter}")
    logger.log(f"DID ranges={did_ranges}")
    logger.log(f"CSV={out_csv}")
    logger.log(f"LOG={out_log}")
    logger.log(f"Retries={args.retries} KeepAliveEvery={args.keepalive_every}")

    resume_state = None if args.no_resume else checkpoint.load()
    start_range_idx = 0
    start_did = None
    if resume_state:
        logger.log(f"Resuming from checkpoint: {resume_state}")
        start_range_idx = resume_state.get("did_range_idx", 0)
        start_did = resume_state.get("did", None)

    ser = None
    try:
        ser = open_serial(port)
        if not elm_init(ser, logger, debug=args.debug):
            logger.log("ELM init failed.", "ERROR")
            sys.exit(1)

        logger.log("Probing selected header...")
        probe_ok = probe_ecu(ser, logger, header, response_filter, debug=args.debug)
        if not probe_ok:
            logger.log(f"Header {header} did not respond to VIN probe.", "WARNING")
            logger.log("Continuing anyway: some ECUs do not answer F190 but do answer other DIDs.", "WARNING")

        set_header(ser, logger, header, response_filter, debug=args.debug)
        enter_session(ser, logger, debug=args.debug)
        keep_alive(ser, logger, debug=args.debug)

        with open(out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([
                "timestamp", "ecu_header", "service", "did",
                "response_type", "negative_code", "response_data", "response_raw", "attempts"
            ])

            total = sum(end_ - start_ for start_, end_ in did_ranges)
            done = 0
            positives = 0
            negatives = 0
            nodata = 0
            session_refreshes = 1

            try:
                for range_idx, (range_start, range_end) in enumerate(did_ranges):
                    if range_idx < start_range_idx:
                        done += (range_end - range_start)
                        continue

                    did_begin = range_start
                    if range_idx == start_range_idx and start_did is not None:
                        did_begin = max(start_did, range_start)

                    logger.log(f"Scanning range 0x{range_start:04X}-0x{range_end - 1:04X}")

                    for did in range(did_begin, range_end):
                        if done > 0 and args.keepalive_every > 0 and (done % args.keepalive_every == 0):
                            keep_alive(ser, logger, debug=args.debug)
                            enter_session(ser, logger, debug=args.debug)
                            session_refreshes += 1

                        result = scan_did(ser, did, header, retries=args.retries, debug=args.debug)
                        w.writerow([
                            result.timestamp, result.ecu_header, result.service, result.did,
                            result.response_type, result.negative_code, result.response_data, result.response_raw,
                            result.attempts
                        ])
                        f.flush()

                        if result.response_type == "positive":
                            positives += 1
                            logger.log(f"[+] DID {result.did} -> {result.response_raw}")
                        elif result.response_type == "negative":
                            negatives += 1
                        elif result.response_type == "nodata":
                            nodata += 1

                        done += 1
                        if done % 25 == 0:
                            print_progress(done, total if total else 1, prefix=f"Scanning {header}")

                        if done % CHECKPOINT_INTERVAL == 0:
                            checkpoint.save({
                                "timestamp": datetime.now().isoformat(),
                                "header": header,
                                "did_range_idx": range_idx,
                                "did": did + 1,
                                "done": done,
                                "positives": positives,
                                "negatives": negatives,
                                "nodata": nodata,
                                "did_ranges": did_ranges,
                                "argv": sys.argv,
                                "script_path": os.path.abspath(__file__),
                            })

                        time.sleep(INTER_CMD_SLEEP)

            except KeyboardInterrupt:
                logger.log("Interrupted by user.", "WARNING")
                checkpoint.save({
                    "timestamp": datetime.now().isoformat(),
                    "header": header,
                    "did_range_idx": range_idx,
                    "did": did,
                    "done": done,
                    "positives": positives,
                    "negatives": negatives,
                    "nodata": nodata,
                    "did_ranges": did_ranges,
                    "argv": sys.argv,
                    "script_path": os.path.abspath(__file__),
                })
                raise

        print()

        summary = {
            "timestamp": ts,
            "port": port,
            "header": header,
            "response_filter": response_filter,
            "service": SERVICE_HEX,
            "did_ranges": did_ranges,
            "probe_ok": probe_ok,
            "csv_file": out_csv,
            "log_file": out_log,
            "checkpoint_file": checkpoint_file,
            "argv": sys.argv,
            "script_path": os.path.abspath(__file__),
            "session_cmd": SESSION_CMD,
            "keepalive_cmd": KEEPALIVE_CMD,
            "session_refreshes": session_refreshes,
        }
        with open(out_summary, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        checkpoint.clear()
        logger.log("Scan complete.")
        logger.log(f"Summary -> {out_summary}")

    finally:
        if ser and ser.is_open:
            ser.close()
        logger.close()

    print("\\nDone.")
    print(f"CSV: {out_csv}")
    print(f"LOG: {out_log}")
    print(f"SUMMARY: {out_summary}")

if __name__ == "__main__":
    main()