"""Extract the raw arm64 Image from Ubuntu's installed EFI kernel on stdout."""
import ctypes
import os
from pathlib import Path
import subprocess
import sys


def image(path):
    section, = (
        row.split() for row in subprocess.check_output(["/usr/bin/objdump", "-h", path]).splitlines()
        if row.split()[1:2] == [b".linux"]
    )
    size, offset = int(section[2], 16), int(section[5], 16)
    with path.open("rb") as src:
        src.seek(offset)
        payload = src.read(size)
    if len(payload) != size:
        raise ValueError("truncated EFI section")
    # Ubuntu wraps a Zstandard frame in a self-decompressing EFI stub.
    frame = payload[payload.index(b"\x28\xb5\x2f\xfd"):]
    length = ctypes.CDLL("libzstd.so.1").ZSTD_findFrameCompressedSize
    length.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    length.restype = ctypes.c_size_t
    n = length(frame, len(frame))
    if not 0 < n <= len(frame):
        raise ValueError("invalid compressed kernel")
    data = subprocess.check_output(["/usr/bin/zstd", "-dc"], input=frame[:n])
    if data[:2] != b"MZ" or data[56:60] != b"ARMd" or len(data) < int.from_bytes(data[16:24], "little"):
        raise ValueError("expected a complete ARM64 kernel Image")
    return data


if __name__ == "__main__":
    if os.uname().machine != "aarch64":
        raise SystemExit("requires a native ARM64 host")
    sys.stdout.buffer.write(image(Path("/boot") / ("vmlinuz-" + os.uname().release)))
