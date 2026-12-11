# SPDX-FileCopyrightText: 2026 Maja Błaszczak
# SPDX-License-Identifier: GPL-3.0

import argparse
import http.client
import re
import sys
from pathlib import Path
from urllib.request import build_opener
from xml.etree import ElementTree

from .catalog import build_label, fetch_builds
from .cdn import DEFAULT_JOBS, CdnRedirects, download, inspect_package
from .extract import extract_images


def extract_firmware(path, directory=None):
    if directory is None:
        directory = path.with_name(f"{path.stem}-images")
    count = extract_images(path, directory)
    print(f"Extracted {count} stock images", file=sys.stderr)


def firmware_identifier(value):
    value = value.strip().upper()
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]*", value):
        raise argparse.ArgumentTypeError("expected a model or CUST code")
    return value


def run_download(args):
    model, cust = args.model, args.cust or ""
    builds = fetch_builds(model, cust)
    if not builds:
        target = f"{model} {cust}" if cust else model
        print(
            f"No firmware in the Team MT catalogue for {target}.",
            file=sys.stderr,
        )
        return 1
    if args.search:
        for build in builds:
            print(*build, sep="\t")
        return 0

    latest = builds[0]
    print(f"Selected {latest.version} ({model}, {cust})", file=sys.stderr)
    version = build_label(latest.version, model, cust)
    destination = args.out / f"{model}-{cust}-{version}.zip"
    opener = build_opener(CdnRedirects)
    archive = download(opener, inspect_package(opener, latest.listing), destination, args.jobs)
    if args.extract:
        extract_firmware(archive)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hifw")
    commands = parser.add_subparsers(dest="command", required=True)

    downloader = commands.add_parser("download")
    downloader.add_argument("model", metavar="MODEL", type=firmware_identifier)
    downloader.add_argument("cust", metavar="CUST", nargs="?", type=firmware_identifier)
    mode = downloader.add_mutually_exclusive_group()
    mode.add_argument("-s", "--search", action="store_true")
    mode.add_argument("-e", "--extract", action="store_true")
    downloader.add_argument("-o", "--out", type=Path, default=Path("."), metavar="DIR")
    downloader.add_argument("-j", "--jobs", type=int, default=DEFAULT_JOBS, metavar="N")

    extractor = commands.add_parser("extract")
    extractor.add_argument("file", metavar="FILE", type=Path)
    extractor.add_argument("-o", "--out", type=Path, metavar="DIR")

    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        parser.print_help()
        return 0
    args = parser.parse_args(argv)

    try:
        if args.command == "download":
            if args.jobs < 1:
                downloader.error("--jobs must be a positive integer")
            if not args.search and not args.cust:
                downloader.error("CUST is required for downloading")
            return run_download(args)
        extract_firmware(args.file, args.out)
        return 0
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
    except (
        OSError,
        ValueError,
        http.client.HTTPException,
        ElementTree.ParseError,
    ) as error:
        print(error, file=sys.stderr)
        return 2
