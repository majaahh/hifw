# SPDX-FileCopyrightText: 2026 Maja Błaszczak
# SPDX-License-Identifier: GPL-3.0

import json
import re
from typing import NamedTuple
from urllib.request import urlopen

from .cdn import cdn_url, read_limited, request

CATALOG = "https://professorjtj.github.io/firmwards.hash"
ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
DIGITS = bytes.maketrans(ALPHABET, bytes(range(64)))
MAX_COMPRESSED_SIZE = 16 * 1024 * 1024
MAX_DECODED_SIZE = 32 * 1024 * 1024
DOTTED_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?")
LEGACY_BUILD = re.compile(r"B([0-9]+)")


class Build(NamedTuple):
    version: str
    region: str
    listing: str


def decode_catalog(compressed):
    digits = compressed.strip().translate(DIGITS)
    literals = [b""] * 24 + [bytes([value]) for value in range(232)]
    table = literals.copy()
    result = bytearray()
    previous = b""
    for low, middle, high in zip(digits[::3], digits[1::3], digits[2::3]):
        if max(low, middle, high) >= 64:
            raise ValueError("Invalid firmware catalogue encoding")
        code = low | (middle << 6) | (high << 12)
        if code < len(table) and table[code]:
            phrase = table[code]
        elif code == len(table) and previous:
            phrase = previous + previous[:1]
        else:
            raise ValueError("Invalid firmware catalogue code")
        if len(result) + len(phrase) > MAX_DECODED_SIZE:
            raise ValueError("Decoded firmware catalogue is too large")
        result.extend(phrase)
        if previous:
            table.append(previous + phrase[:1])
            if len(table) == 262143:
                table = literals.copy()
        previous = phrase
    return result.decode("latin-1")


def catalog_rows(text):
    text = text.lstrip()
    if not text.startswith("["):
        raise ValueError("Invalid firmware catalogue")
    decoder = json.JSONDecoder()
    separator = re.compile(r"[\s,]*")
    cursor = 1
    while cursor < len(text):
        cursor = separator.match(text, cursor).end()
        if cursor == len(text) or text[cursor] == "]":
            break
        try:
            row, cursor = decoder.raw_decode(text, cursor)
        except json.JSONDecodeError:
            break
        if isinstance(row, list):
            yield row


def build_order(build):
    version = build.version.upper()
    dotted = DOTTED_VERSION.search(version)
    legacy = LEGACY_BUILD.search(version)
    if dotted:
        number = tuple(map(int, dotted[0].split(".")))
    else:
        number = (0, int(legacy[1]) if legacy else 0)
    natural = tuple(
        int(part) if index % 2 else part
        for index, part in enumerate(re.split(r"([0-9]+)", version))
    )
    return number, natural


def build_label(version, model, cust):
    tail = version.upper().removeprefix(model).lstrip(" -")
    tail = tail.removeprefix(cust).lstrip(" -")
    match = DOTTED_VERSION.search(tail) or LEGACY_BUILD.search(tail)
    if match:
        start = match.start()
        tail = tail[start:]
    label = re.sub(r"[^A-Z0-9.-]+", "_", tail).strip("._-")
    if not label:
        raise ValueError(f"No usable build label in {version!r}")
    return label


def find_builds(compressed, model, region):
    matches = {}
    for row in catalog_rows(decode_catalog(compressed)):
        if len(row) < 5 or not all(isinstance(row[i], str) for i in (1, 3, 4)):
            continue
        identifiers = [value.strip() for value in row[1].split(" - ")]
        cust = identifiers[-1] if len(identifiers) > 1 else ""
        if identifiers[0].upper() != model or (region and cust.upper() != region):
            continue
        version = row[3].strip()
        if not version:
            continue
        try:
            build = Build(version, cust, cdn_url(row[4]))
        except ValueError:
            continue
        matches[build] = None
    return sorted(matches, key=build_order, reverse=True)


def fetch_builds(model, region):
    with urlopen(request(CATALOG), timeout=120) as response:
        return find_builds(read_limited(response, MAX_COMPRESSED_SIZE), model, region)
