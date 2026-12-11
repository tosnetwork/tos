#!/usr/bin/env python3
"""Check preregistered N6 plans before running the performance matrix."""

import argparse
import json
from pathlib import Path

from pq_measurement_manifest import ManifestError, audit_collection_matrix


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--acceptance-criteria", type=Path, required=True)
    parser.add_argument("--test-matrix", type=Path, required=True)
    parser.add_argument("--host-inventory", type=Path, required=True)
    parser.add_argument("--n5-closure", type=Path, required=True)
    parser.add_argument("manifests", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        result = audit_collection_matrix(
            args.manifests,
            args.acceptance_criteria,
            args.test_matrix,
            args.host_inventory,
            args.n5_closure,
        )
    except (ManifestError, OSError, UnicodeError, json.JSONDecodeError) as error:
        raise SystemExit(f"N6_COLLECTION_MATRIX_FAILURE: {error}") from error
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
