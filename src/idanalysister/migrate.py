"""Offline data migration. Example: python -m idanalysister.migrate report old.json review.json"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from idanalysister.api.reading import MAX_FILE_BYTES, load_document
from idanalysister.api.workbench import migrate_report
from idanalysister.config.portable import ARCHITECTURES, migrate_config
from idanalysister.errors import IdanalysisterError


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("report", "config"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, help="new UTF-8 JSON file, never overwritten")
    parser.add_argument("--architecture", choices=ARCHITECTURES, default="auto")
    parser.add_argument("--database-id", default="offline-import", help="local project identifier, not an input path")
    options = parser.parse_args(argv)
    if options.destination.suffix.lower() != ".json":
        parser.error("choose a new .json destination")
    try:
        data = load_document(options.source)
        if options.kind == "config":
            result = migrate_config(data, architecture=options.architecture)
        else:
            arch = "unknown" if options.architecture == "auto" else options.architecture
            result = migrate_report(data, database_id=options.database_id, architecture=arch).to_dict()
        content = (json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(content) > MAX_FILE_BYTES:
            raise ValueError("result exceeds the session size limit")
        with options.destination.open("xb") as stream:
            stream.write(content)
    except (OSError, ValueError, TypeError, KeyError, IdanalysisterError, RecursionError) as error:
        parser.error(f"could not migrate {options.kind} ({type(error).__name__}). Check input and destination.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
