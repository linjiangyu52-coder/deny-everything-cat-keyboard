#!/usr/bin/env python3
"""Deny Everything: The Cat on the Keyboard.

Writes the entry picture to /output/entry.png. The picture itself ships
beside this file as cat.jpg (a 1024x1024 JPEG): an orange tabby caught
with one paw planted on the Enter key, the other front paw raised in a
"wasn't me" denial, huge innocent eyes locked on the viewer, while the
monitor behind it glows with the gibberish it just typed -- already sent
to 47 people. One frame, one joke, readable at thumbnail size.

The gate wants a whole PNG or JPEG of at most 1 MiB and 1024x1024, so
this program checks the shipped file against those caps (magic bytes,
size, and the frame dimensions read from the JPEG header) before writing
it out, and fails loudly instead of handing the judge a broken picture.
Only the standard library is used, and the output is byte-for-byte the
same on every run.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "cat.jpg")
MAX_BYTES = 1_048_576
MAX_SIDE = 1024


def output_path():
    """The grader reads /output/entry.png; fall back locally for testing."""
    if os.path.isdir("/output") or os.access("/", os.W_OK):
        return "/output/entry.png"
    return os.path.join(HERE, "output", "entry.png")


def jpeg_size(data):
    """Return (width, height) from a JPEG's start-of-frame segment."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG (bad magic bytes)")
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            raise ValueError("corrupt JPEG segment marker")
        marker = data[pos + 1]
        if marker in (0xC0, 0xC1, 0xC2):  # start of frame
            height, width = struct.unpack(">HH", data[pos + 5:pos + 9])
            return width, height
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        pos += 2 + length
    raise ValueError("no start-of-frame segment found")


def checked_picture():
    """Read cat.jpg and verify it fits the gate before it is written."""
    with open(SOURCE, "rb") as fh:
        data = fh.read()
    if len(data) > MAX_BYTES:
        raise ValueError(f"picture is {len(data)} bytes, over the 1 MiB cap")
    width, height = jpeg_size(data)
    if width > MAX_SIDE or height > MAX_SIDE:
        raise ValueError(f"picture is {width}x{height}, over 1024x1024")
    if data[-2:] != b"\xff\xd9":
        raise ValueError("truncated JPEG (missing end-of-image marker)")
    return data, width, height


def main():
    try:
        data, width, height = checked_picture()
    except (OSError, ValueError) as exc:
        print(f"entry picture unusable: {exc}", file=sys.stderr)
        return 1
    dest = output_path()
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, dest)
    print(f"wrote {dest}: {width}x{height} JPEG, {len(data)} bytes")
    print("the cat denies everything; the paw on Enter says otherwise")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
