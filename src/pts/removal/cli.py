"""python -m pts.removal.cli {genkey|check-catalog|import-ca-registry|preview}"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pts.removal.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("genkey", help="print a new PTS_REMOVAL_PROFILE_KEY")
    sub.add_parser("check-catalog", help="validate the catalog and print a summary")
    imp = sub.add_parser(
        "import-ca-registry", help="convert the California registry CSV to a catalog file"
    )
    imp.add_argument("csv")
    imp.add_argument("-o", "--output", default="ca-registry-brokers.yaml")
    pv = sub.add_parser("preview", help="render the request email for one broker (nothing is sent)")
    pv.add_argument("broker_id")
    pv.add_argument("profile_json", help="JSON file with a SubjectProfile")
    a = p.parse_args(argv)

    if a.cmd == "genkey":
        from .profile import generate_key

        print(generate_key())
    elif a.cmd == "check-catalog":
        from .catalog import get_catalog

        cat = get_catalog()
        HUMAN = ("manual", "platform")  # noqa: N806
        for b in cat.brokers:
            kinds = ", ".join(
                f"{m.type}{'' if m.automatable or m.type in HUMAN else ' (needs a person)'}"
                for m in b.methods
            )
            print(f"{b.id:28} {kinds}")
        auto = sum(any(m.automatable for m in b.methods) for b in cat.brokers)
        print(f"\n{len(cat.brokers)} brokers, {auto} with an automatable method")
    elif a.cmd == "import-ca-registry":
        from .catalog import builtin_catalog
        from .registry_import import import_registry

        cat = import_registry(
            Path(a.csv).read_text(encoding="utf-8-sig", errors="replace"), builtin_catalog()
        )
        data = {
            "brokers": [
                b.model_dump(mode="json", exclude_none=True, exclude_defaults=False)
                for b in cat.brokers
            ]
        }
        Path(a.output).write_text(
            yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
        print(
            f"wrote {len(cat.brokers)} brokers to {a.output}; "
            f"set PTS_REMOVAL_EXTRA_CATALOG={a.output}"
        )
    elif a.cmd == "preview":
        from .catalog import MethodType, get_catalog
        from .letters import render_request
        from .profile import SubjectProfile

        b = get_catalog().get(a.broker_id)
        prof = SubjectProfile.model_validate(json.loads(Path(a.profile_json).read_text()))
        method = next((m for m in b.methods if m.type is MethodType.email), None)
        if not method:
            print(f"{b.name} has no email method", file=sys.stderr)
            return 1
        letter = render_request(b, method, prof)
        print(f"To: {method.email}\nSubject: {letter.subject}\n\n{letter.body}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
