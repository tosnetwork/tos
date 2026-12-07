"""Verify two test-quic-sender processes reserve UDP port pairs across job temp dirs."""

import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager


@contextmanager
def allocated_port(binary, base):
    with tempfile.TemporaryDirectory() as temp_dir:
        with subprocess.Popen(
            [binary, "-p", str(base), "--hold-test-port"],
            env={**os.environ, "TMPDIR": temp_dir},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as process:
            try:
                yield int(process.stdout.readline())
            finally:
                process.stdin.close()
            if process.wait() != 0:
                raise RuntimeError("port allocator exited unsuccessfully")


def main(binary):
    offset = 1000  # QuicSender::NODE_PORT_OFFSET
    with allocated_port(binary, 25000) as first:
        for base in (first, first + offset):
            with allocated_port(binary, base) as second:
                if {first, first + offset} & {second, second + offset}:
                    raise AssertionError(f"overlapping port pairs at {first} and {second}")


if __name__ == "__main__":
    main(sys.argv[1])
