#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re


def bytes_from_hex(hex_string: str):
    hex_string = re.sub(r'[^0-9A-Fa-f]', '', hex_string).upper()
    return [hex_string[i:i+2] for i in range(0, len(hex_string), 2)]


def decode_isotp_response_raw(raw: str):
    """
    Decode a response_raw string like:
      739105362F1A2130607 739211508420A0E1306 ...
    into a reconstructed UDS payload.
    """
    frames = []

    for token in raw.split():
        m = re.fullmatch(r'([0-9A-Fa-f]{3})([0-9A-Fa-f]+)', token.strip())
        if not m:
            continue

        can_id, data = m.groups()
        data_bytes = [data[i:i+2].upper() for i in range(0, len(data), 2)]
        frames.append((can_id.upper(), data_bytes))

    if not frames:
        raise ValueError("No valid CAN/ISO-TP frames found")

    first_can_id, ff = frames[0]

    if len(ff) < 5 or (int(ff[0], 16) >> 4) != 0x1:
        raise ValueError("First frame not detected")

    uds_len = ((int(ff[0], 16) & 0x0F) << 8) | int(ff[1], 16)
    sid = ff[2]
    did = ff[3] + ff[4]

    payload = ff[5:]  # payload after SID+DID

    expected_sn = 1
    for can_id, b in frames[1:]:
        if not b:
            continue

        pci_type = int(b[0], 16) >> 4
        if pci_type == 0x2:
            sn = int(b[0], 16) & 0x0F
            # optional check; do not fail hard
            if sn != (expected_sn & 0x0F):
                pass
            payload.extend(b[1:])
            expected_sn += 1

    # uds_len includes SID + DID bytes
    payload = payload[: max(0, uds_len - 3)]

    return {
        "can_id": first_can_id,
        "uds_len": uds_len,
        "sid": sid,
        "did": did,
        "payload_bytes": payload,
        "payload_hex": "".join(payload),
    }


def decode_hybrid_concatenated(raw: str):
    """
    Decode hybrid strings like:
      F1A085841373921060718052...
    i.e. DID at the start + embedded 73921 / 73922 / ... markers with no spaces.
    """
    raw = re.sub(r'[^0-9A-Fa-f]', '', raw).upper()

    if not (raw.startswith("F1A0") or raw.startswith("F1A2")):
        raise ValueError("Hybrid decoder expects a string starting with F1A0 or F1A2")

    did = raw[:4]
    rest = raw[4:]

    # Initial bytes before the first embedded frame marker
    parts = rest.split("7392", 1)
    first_chunk = parts[0]
    payload = bytes_from_hex(first_chunk)

    if len(parts) == 1:
        # No embedded markers found; assume already-clean payload after DID
        return {
            "can_id": "",
            "uds_len": len(payload) + 3,
            "sid": "62",
            "did": did,
            "payload_bytes": payload,
            "payload_hex": "".join(payload),
        }

    suffix = "7392" + parts[1]

    # Each embedded chunk should look like:
    #   7392N + 14 hex chars
    # where N is the CF sequence nibble, and 14 hex chars = 7 payload bytes
    matches = re.findall(r'7392([0-9A-F])([0-9A-F]{14})', suffix)
    if not matches:
        raise ValueError("No embedded 7392N frames found in hybrid string")

    for sn, data14 in matches:
        payload.extend(bytes_from_hex(data14))

    return {
        "can_id": "739",
        "uds_len": len(payload) + 3,
        "sid": "62",
        "did": did,
        "payload_bytes": payload,
        "payload_hex": "".join(payload),
    }


def decode_any(raw: str):
    raw = raw.strip().upper()

    # Mode 1: true response_raw with spaces
    if raw.startswith("739") and " " in raw:
        return decode_isotp_response_raw(raw)

    # Mode 2: hybrid concatenated
    if raw.startswith("F1A0") or raw.startswith("F1A2"):
        return decode_hybrid_concatenated(raw)

    raise ValueError("Unknown input format")


def chunk_bytes(byte_list, size):
    for i in range(0, len(byte_list), size):
        yield i, byte_list[i:i+size]


def try_ascii(byte_list):
    chars = []
    for b in byte_list:
        v = int(b, 16)
        chars.append(chr(v) if 32 <= v <= 126 else ".")
    return "".join(chars)


def inspect_f1a0(payload_bytes):
    rows = []

    for offset, chunk in chunk_bytes(payload_bytes, 8):
        if len(chunk) < 8:
            break

        prefix = chunk[:2]
        tail6 = chunk[2:8]
        vals = [int(x, 16) for x in tail6]
        yy, mm, dd, hh, mi, ss = vals

        plausible = (
            0 <= yy <= 99 and
            1 <= mm <= 12 and
            1 <= dd <= 31 and
            0 <= hh <= 23 and
            0 <= mi <= 59 and
            0 <= ss <= 59
        )

        row = {
            "offset": offset,
            "raw": " ".join(chunk),
            "prefix_hex": " ".join(prefix),
            "tail6_hex": " ".join(tail6),
            "ascii": try_ascii(chunk),
            "timestamp_like": f"{yy:02d}-{mm:02d}-{dd:02d} {hh:02d}:{mi:02d}:{ss:02d}" if plausible else ""
        }
        rows.append(row)

    return rows


def parse_f1a2_records(payload_bytes):
    records = []

    for offset, chunk in chunk_bytes(payload_bytes, 8):
        if len(chunk) < 8:
            break

        ts = chunk[:6]
        tail = chunk[6:8]

        vals = [int(x, 16) for x in ts]
        yy, mm, dd, hh, mi, ss = vals

        plausible = (
            0 <= yy <= 99 and
            1 <= mm <= 12 and
            1 <= dd <= 31 and
            0 <= hh <= 23 and
            0 <= mi <= 59 and
            0 <= ss <= 59
        )

        records.append({
            "offset": offset,
            "raw": " ".join(chunk),
            "timestamp_like": f"{yy:02d}-{mm:02d}-{dd:02d} {hh:02d}:{mi:02d}:{ss:02d}" if plausible else "",
            "tail_hex": "".join(tail),
            "tail_dec": int("".join(tail), 16),
        })

    return records


if __name__ == "__main__":
    raw = "F1A0858413739210607180525844573922130607153806837392384130607150842739248247130607150873925208184130607147392636008047130607739271433537F84130673928051055027E47137392906051048597D847392A1306051015307C7392B471306051001487392C7B8413060509567392D327A47130605087392E561279841306017392F073447784713067392001073430778413739210601072257764773922130601072232757392387130601070943739247447130601070973925207384130601067392656297247130601739270656067184130673928010653397047137392906010653166F847392A1305311925396E7392B471305311922237392C6D8413053119217392D476C47130531157392E43276B841305307392F1911256A47130573920301911056984137392105301109326847739221305301059286773923841305281852517392466471305281852739252765841305281873926260664471305287392718254963841305739282818203362471373929052818201261847392A130528103850607392B471305281038287392C5F8413052810147392D565E47130528107392E14370000000000"

    decoded = decode_any(raw)

    print("CAN ID     :", decoded["can_id"])
    print("UDS length :", decoded["uds_len"])
    print("SID        :", decoded["sid"])
    print("DID        :", decoded["did"])
    print("Payload len:", len(decoded["payload_bytes"]))
    print("Payload hex:", decoded["payload_hex"])
    print()

    did = decoded["did"].upper()

    if did == "F1A0":
        print("=== F1A0 chunks ===")
        for r in inspect_f1a0(decoded["payload_bytes"])[:12]:
            print(r)

    elif did == "F1A2":
        print("=== F1A2 records ===")
        for r in parse_f1a2_records(decoded["payload_bytes"]):
            print(r)
