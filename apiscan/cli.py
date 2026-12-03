"""Command line entry point: python -m apiscan --config scan.yaml"""
import argparse
import sys

from .config import ConfigError, load_config
from .models import SEVERITIES, severity_rank
from .report import to_html, to_json, to_text
from .scanner import run_scan


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="apiscan",
        description="Check an API against common OWASP API Security Top 10 problems, "
                    "using its OpenAPI file. Only for APIs you are allowed to test.")
    parser.add_argument("--config", required=True, help="scan configuration file (YAML)")
    parser.add_argument("--json", metavar="FILE", help="write a JSON report")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high",
                        help="exit with code 1 if a finding of this severity or higher exists (default: high)")
    args = parser.parse_args(argv)

    try:
        result = run_scan(load_config(args.config))
    except (ConfigError, OSError) as error:
        print(f"apiscan: {error}", file=sys.stderr)
        return 2

    print(to_text(result))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            handle.write(to_json(result))
    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(to_html(result))

    threshold = severity_rank(args.fail_on)
    return 1 if any(severity_rank(f.severity) >= threshold for f in result.findings) else 0
