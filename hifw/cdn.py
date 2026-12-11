# SPDX-FileCopyrightText: 2026 Maja Błaszczak
# SPDX-License-Identifier: GPL-3.0

import hashlib
import os
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from http import HTTPStatus
from pathlib import Path
from threading import Event, Lock
from time import monotonic
from typing import NamedTuple
from urllib.error import HTTPError
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request
from xml.etree import ElementTree

CDN_HOSTS = {
    "update.dbankcdn.com",
    "update.hicloud.com",
    "updatessl.dbankcdn.com",
}
CHUNK = 1024 * 1024
PARALLEL_MIN_SIZE = 32 * 1024 * 1024
DEFAULT_JOBS = 4


class Package(NamedTuple):
    url: str
    filename: str
    size: int
    md5: str


class RangeUnavailable(Exception):
    pass


def cdn_url(url):
    address = urlsplit(url)
    ports = {"http": 80, "https": 443}
    if (
        address.scheme not in ports
        or address.hostname not in CDN_HOSTS
        or address.username is not None
        or address.port not in (None, ports[address.scheme])
    ):
        raise ValueError(f"Unexpected Huawei CDN URL: {url}")
    return urlunsplit(("https", address.hostname, address.path or "/", address.query, ""))


class CdnRedirects(HTTPRedirectHandler):
    # pylint: disable-next=too-many-arguments,too-many-positional-arguments
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            target = cdn_url(newurl)
        except ValueError:
            fp.close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, target)


def request(url):
    return Request(url, headers={"User-Agent": "hifw/1.0"})


def read_limited(response, limit):
    body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"Response exceeds {limit:,} bytes")
    return body


def primary_entry(manifest):
    first = None
    for entry in manifest.iter():
        if not entry.get("package", "").strip():
            continue
        if entry.get("name") in {"base", "common"}:
            return entry
        if first is None:
            first = entry
    return first


def inspect_package(opener, source):
    address = urlsplit(source)
    path = address.path
    if path.lower().endswith("/filelist.xml"):
        candidates = [source]
    else:
        directory = urlunsplit(("https", address.netloc, path.rstrip("/") + "/", "", ""))
        candidates = [urljoin(directory, "filelist.xml")]
        if not path.rstrip("/").lower().endswith("/full"):
            candidates.append(urljoin(directory, "full/filelist.xml"))

    for candidate in candidates:
        try:
            with opener.open(request(candidate), timeout=120) as response:
                effective_url = response.geturl()
                manifest = ElementTree.fromstring(read_limited(response, 4 * CHUNK))
        except HTTPError as error:
            if error.code not in {404, 410}:
                raise
            error.close()
            continue
        entry = primary_entry(manifest)
        if entry is not None:
            return package_metadata(manifest, effective_url, entry)
    raise ValueError("Huawei filelist.xml has no primary package")


def file_metadata(manifest, listing, address, filename):
    matches = []
    for node in manifest.iter():
        if node.tag.rsplit("}", 1)[-1] != "file":
            continue
        fields = {child.tag.rsplit("}", 1)[-1]: (child.text or "").strip() for child in node}
        path = fields.get("dpath", "")
        reference = urlsplit(urljoin(listing, path))
        if path in {filename, unquote(address.path.lstrip("/"))} or (
            path and reference.hostname == address.hostname and reference.path == address.path
        ):
            matches.append(fields)
    if len(matches) != 1 or not re.fullmatch(r"[0-9]+", matches[0].get("size", "")):
        raise ValueError("Huawei filelist.xml has no unique size for the ZIP")
    return matches[0]


def package_metadata(manifest, listing, entry):
    subpath = entry.get("subpath", "").strip().rstrip("/")
    base = urljoin(listing, subpath + "/") if subpath else listing
    url = cdn_url(urljoin(base, entry.attrib["package"].strip()))
    address = urlsplit(url)
    filename = unquote(address.path.rsplit("/", 1)[-1])
    if not filename.lower().endswith(".zip") or re.search(r"[/\\\x00-\x1f\x7f]", filename):
        raise ValueError("Huawei filelist.xml has an invalid ZIP filename")

    fields = file_metadata(manifest, listing, address, filename)
    size = int(fields["size"])
    if size <= 0:
        raise ValueError("Huawei filelist.xml has an invalid ZIP size")
    md5 = fields.get("md5", "").lower()
    if md5 and not re.fullmatch(r"[a-f0-9]{32}", md5):
        raise ValueError("Huawei filelist.xml has an invalid MD5 checksum")
    return Package(url, filename, size, md5)


class Progress:
    def __init__(self, total):
        self.total = total
        self.received = 0
        self.visible = sys.stderr.isatty()
        self.lock = Lock()
        self.started = monotonic()
        self.next_update = self.started + 0.1

    def __enter__(self):
        if self.visible:
            self.render(self.started)
        return self

    def advance(self, count):
        if not self.visible:
            return
        with self.lock:
            self.received += count
            now = monotonic()
            if self.received < self.total and now >= self.next_update:
                self.render(now)
                self.next_update = now + 0.1

    def render(self, now):
        filled = 30 * self.received // self.total
        percent = 100 * self.received // self.total
        meter = "#" * filled + "-" * (30 - filled)
        elapsed = now - self.started
        speed = self.received / (1024 * 1024 * elapsed) if elapsed > 0 else 0
        print(
            f"\r[{meter}] {percent:3d}%  {speed:7.2f} MiB/s",
            end="",
            file=sys.stderr,
            flush=True,
        )

    def __exit__(self, exc_type, *_):
        if not self.visible:
            return
        if exc_type is None:
            self.render(monotonic())
        print(file=sys.stderr)


def transfer(package, source, output=None, progress=None):
    checksum = hashlib.md5(usedforsecurity=False) if package.md5 else None
    size = 0
    while chunk := source.read(CHUNK):
        size += len(chunk)
        if size > package.size:
            raise ValueError(f"{package.filename} exceeds its listed size")
        if checksum is not None:
            checksum.update(chunk)
        if output is not None:
            output.write(chunk)
        if progress is not None:
            progress.advance(len(chunk))
    if size != package.size:
        raise ValueError(f"{package.filename} failed the size check")
    if checksum is not None and checksum.hexdigest() != package.md5:
        raise ValueError(f"{package.filename} failed the MD5 check")


def open_range(opener, package, start, stop, etag=None):
    query = request(package.url)
    query.add_header("Range", f"bytes={start}-{stop - 1}")
    if etag is not None:
        query.add_header("If-Range", etag)
    try:
        response = opener.open(query, timeout=15)
    except HTTPError as error:
        if error.code not in {400, 403, 405, 412, 416, 429, 501}:
            raise
        error.close()
        raise RangeUnavailable from error
    expected = f"bytes {start}-{stop - 1}/{package.size}"
    if (
        response.status != HTTPStatus.PARTIAL_CONTENT
        or response.headers.get("Content-Range") != expected
        or (etag is not None and response.headers.get("ETag") != etag)
    ):
        response.close()
        raise RangeUnavailable
    return response


def download_ranges(opener, package, target, progress, jobs):
    with open_range(opener, package, 0, 1) as probe:
        etag = probe.headers.get("ETag", "")
    etag = etag if etag.startswith('"') else None
    if not etag and not package.md5:
        raise RangeUnavailable

    cancelled = Event()
    with target.open("wb") as output:
        output.truncate(package.size)

    def copy_range(start, stop):
        with (
            open_range(opener, package, start, stop, etag) as source,
            target.open("r+b") as output,
        ):
            output.seek(start)
            remaining = stop - start
            while remaining and not cancelled.is_set():
                chunk = source.read(min(CHUNK, remaining))
                if not chunk:
                    raise ValueError("Incomplete HTTP byte range")
                output.write(chunk)
                progress.advance(len(chunk))
                remaining -= len(chunk)
            if not cancelled.is_set() and source.read(1):
                raise ValueError("HTTP byte range exceeds its listed size")

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        try:
            parts = [
                pool.submit(
                    copy_range,
                    package.size * part // jobs,
                    package.size * (part + 1) // jobs,
                )
                for part in range(jobs)
            ]
            for part in as_completed(parts):
                part.result()
        except BaseException:
            cancelled.set()
            raise

    if package.md5:
        with target.open("rb") as source:
            transfer(package, source)


def fetch_package(opener, package, target, jobs):
    if jobs > 1 and package.size >= PARALLEL_MIN_SIZE:
        try:
            with Progress(package.size) as progress:
                download_ranges(opener, package, target, progress, min(jobs, package.size))
            return
        except RangeUnavailable:
            print("Using a single connection", file=sys.stderr)

    with (
        Progress(package.size) as progress,
        opener.open(request(package.url), timeout=120) as source,
    ):
        length = source.headers.get("Content-Length")
        if length is not None and int(length) != package.size:
            raise ValueError("Download length differs from Huawei filelist.xml")
        with target.open("wb") as output:
            transfer(package, source, output, progress)


def download(opener, package, destination, jobs=DEFAULT_JOBS):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if not destination.is_file() or destination.stat().st_size != package.size:
            raise ValueError(f"{destination.name} failed the size check")
        if package.md5:
            with destination.open("rb") as source:
                transfer(package, source)
        print(f"Using existing {destination.name}", file=sys.stderr)
        return destination

    print(f"Downloading {destination.name}", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix=".hifw-", dir=destination.parent) as staging:
        temporary = Path(staging) / destination.name
        fetch_package(opener, package, temporary, jobs)
        os.link(temporary, destination)
    return destination
