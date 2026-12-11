# SPDX-FileCopyrightText: 2026 Maja Błaszczak
# SPDX-License-Identifier: GPL-3.0

import os
import re
import struct
import tempfile
from contextlib import contextmanager
from pathlib import Path
from zipfile import BadZipFile, ZipFile
from zlib import crc32

MAGIC = b"\x55\xaa\x5a\xa5"
PREAMBLE_SIZE = 92
HEADER = struct.Struct("<4sI16xI32x32s6x")
COPY_SIZE = 1024 * 1024
METADATA = {
    "amss_ver",
    "amss_verlist",
    "base_ver",
    "base_verlist",
    "crc",
    "curver",
    "md5rsa",
    "package_type",
    "sha256rsa",
    "verlist",
}


@contextmanager
def open_app(path):
    if path.suffix.lower() == ".app":
        with path.open("rb") as source:
            yield source, os.fstat(source.fileno()).st_size
        return

    with ZipFile(path) as archive:
        matches = [
            entry
            for entry in archive.infolist()
            if not entry.is_dir() and entry.filename.rsplit("/", 1)[-1].lower() == "update.app"
        ]
        if len(matches) != 1:
            raise ValueError("Firmware ZIP must contain exactly one UPDATE.APP")
        entry = matches[0]
        if entry.flag_bits & 1:
            raise ValueError("UPDATE.APP in the firmware ZIP is encrypted")
        with archive.open(entry) as source:
            yield source, entry.file_size


def read_exact(source, size):
    contents = source.read(size)
    if len(contents) != size:
        raise ValueError("Truncated UPDATE.APP")
    return contents


def copy_image(source, target, size, checksum):
    expected = checksum.strip(b"\x00 ")
    verify = re.fullmatch(rb"[0-9a-fA-F]{8}", expected)
    actual = 0
    with target.open("xb") as output:
        while size:
            chunk = read_exact(source, min(size, COPY_SIZE))
            output.write(chunk)
            if verify:
                actual = crc32(chunk, actual)
            size -= len(chunk)
    if verify and actual != int(expected, 16):
        raise ValueError(f"{target.name} failed its UPDATE.APP CRC check")


def skip_payload(source, size):
    while size:
        length = min(size, COPY_SIZE)
        read_exact(source, length)
        size -= length


def read_checksum(source, size):
    if size <= 256:
        return read_exact(source, size)
    skip_payload(source, size)
    return b""


def image_name(raw):
    name = raw.partition(b"\x00")[0].strip().lower()
    name = name.removesuffix(b".img")
    if not re.fullmatch(rb"[a-z0-9][a-z0-9_.-]*", name):
        raise ValueError("Invalid image name in UPDATE.APP")
    return name.decode("ascii")


def unpack_app(source, total, target):
    magic = read_exact(source, len(MAGIC))
    offset = 0
    if magic != MAGIC:
        offset = PREAMBLE_SIZE
        read_exact(source, PREAMBLE_SIZE - len(MAGIC))
        magic = read_exact(source, len(MAGIC))

    count = 0
    while True:
        if magic != MAGIC:
            raise ValueError(f"Invalid UPDATE.APP record at byte {offset}")
        _, header_size, size, raw_name = HEADER.unpack(
            magic + read_exact(source, HEADER.size - len(MAGIC))
        )
        if header_size < HEADER.size:
            raise ValueError(f"Invalid UPDATE.APP header at byte {offset}")
        end = offset + header_size + size
        if end > total:
            raise ValueError("Truncated UPDATE.APP image")
        checksum = read_checksum(source, header_size - HEADER.size)
        if size:
            name = image_name(raw_name)
            if name in METADATA:
                skip_payload(source, size)
            else:
                copy_image(source, target / f"{name}.img", size, checksum)
                count += 1
        if end == total:
            break
        offset = (end + 3) & ~3
        read_exact(source, offset - end)
        if offset == total:
            break
        magic = read_exact(source, len(MAGIC))

    if not count:
        raise ValueError("UPDATE.APP contains no stock images")
    return count


def publish_images(images, destination):
    published = []
    try:
        for image in images.iterdir():
            output = destination / image.name
            try:
                os.link(image, output)
            except FileExistsError as error:
                raise FileExistsError(f"Image already exists: {image.name}") from error
            published.append(output)
    except BaseException:
        for output in published:
            output.unlink()
        raise


def extract_images(path, destination):
    if path.suffix.lower() not in {".app", ".zip"}:
        raise ValueError("Expected a firmware ZIP or UPDATE.APP")
    existing = destination.is_dir()
    if not existing and (destination.exists() or destination.is_symlink()):
        raise ValueError(f"Output is not a directory: {destination.name}")
    staging_parent = destination if existing else destination.parent
    staging_parent.mkdir(parents=True, exist_ok=True)

    try:
        with tempfile.TemporaryDirectory(dir=staging_parent, prefix=".hifw-extract-") as staging:
            images = Path(staging) / "images"
            images.mkdir()
            with open_app(path) as (source, total):
                count = unpack_app(source, total, images)
            if existing:
                publish_images(images, destination)
            else:
                images.rename(destination)
    except (BadZipFile, NotImplementedError) as error:
        raise ValueError(f"Unable to read firmware ZIP: {error}") from error
    return count
