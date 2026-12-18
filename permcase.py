import argparse
import json
import sys
from pathlib import Path

VERSION = "0.1.0"
LIMIT = 2 * 1024 * 1024
FIELDS = {"role", "action", "resource", "allowed"}


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("nonstandard JSON constant")


def read_matrix(path):
    with Path(path).open("rb") as source:
        raw = source.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("file exceeds 2 MiB")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=reject_constant)
    if not isinstance(data, list):
        raise ValueError("expected a JSON array")
    matrix = {}
    for index, row in enumerate(data, 1):
        if not isinstance(row, dict) or row.keys() != FIELDS:
            raise ValueError(f"case {index}: expected role, action, resource, and allowed")
        key = tuple(row[name] for name in ("role", "action", "resource"))
        if not all(isinstance(value, str) and value.strip() and len(value) <= 160
                   and value.isprintable() for value in key):
            raise ValueError(f"case {index}: invalid text label")
        if type(row["allowed"]) is not bool:
            raise ValueError(f"case {index}: allowed must be true or false")
        if key in matrix:
            raise ValueError(f"case {index}: duplicate decision")
        matrix[key] = row["allowed"]
    return matrix


def compare(before, after):
    results = []
    for role, action, resource in sorted(before.keys() | after.keys()):
        key = role, action, resource
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        kind = ("added" if old is None else "removed" if new is None
                else "granted" if new else "revoked")
        results.append({"change": kind, "role": role, "action": action,
                        "resource": resource, "before": old, "after": new})
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(prog="permcase", description="Diff two local authorization decision matrices.")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    diff = commands.add_parser("diff", help="compare a baseline against a new snapshot")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.add_argument("--json", action="store_true", help="print structured output")
    args = parser.parse_args(argv)
    matrices = []
    for label, path in (("baseline", args.before), ("candidate", args.after)):
        try:
            matrices.append(read_matrix(path))
        except OSError:
            print(f"permcase: cannot read {label}", file=sys.stderr)
            return 2
        except (UnicodeError, json.JSONDecodeError, RecursionError):
            print(f"permcase: {label}: invalid UTF-8 JSON", file=sys.stderr)
            return 2
        except ValueError as error:
            print(f"permcase: {label}: {error}", file=sys.stderr)
            return 2
    changes = compare(*matrices)
    if args.json:
        print(json.dumps({"changes": changes}, ensure_ascii=True))
    elif changes:
        for row in changes:
            fields = " / ".join(json.dumps(row[key], ensure_ascii=True)
                                for key in ("role", "action", "resource"))
            print(f"{row['change']:7} {fields}")
    else:
        print("no policy changes")
    return int(bool(changes))


if __name__ == "__main__":
    raise SystemExit(main())
