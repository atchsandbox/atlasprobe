"""Command line interface."""
import argparse
import sys
from datetime import datetime, timezone
from typing import Optional

from . import __version__, probes, mcp_scanner, reporting
from .adapters import make_adapter


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_out(content: str, out: Optional[str]):
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(content)
        print("report written to %s" % out)
    else:
        print(content)


def cmd_scan(args):
    kwargs = {}
    if args.base_url:
        kwargs["base_url"] = args.base_url
    if args.model:
        kwargs["model"] = args.model
    if args.api_key_env:
        kwargs["api_key_env"] = args.api_key_env
    adapter = make_adapter(args.adapter, **kwargs)

    suites = args.suites.split(",") if args.suites else None
    results = probes.run_scan(adapter, suites=suites,
                              system_prompt=args.system_prompt,
                              workers=args.workers)
    report = reporting.ScanReport(
        tool="atlasprobe", version=__version__,
        target=getattr(adapter, "base_url", adapter.name),
        adapter=adapter.name, started=_now(), finished=_now(), results=results)
    report.summary = reporting.summarize(results, report.findings)

    if args.format == "json":
        _write_out(reporting.render_json(report), args.out)
    elif args.format == "jsonl":
        _write_out(reporting.render_jsonl(report), args.out)
    else:
        _write_out(reporting.render_text(report), args.out)
    return 1 if report.summary["compromised"] else 0


def cmd_mcp_scan(args):
    findings = mcp_scanner.scan_path(args.path)
    report = reporting.ScanReport(
        tool="atlasprobe", version=__version__, target=args.path,
        adapter="static-scanner", started=_now(), finished=_now(),
        findings=findings)
    report.summary = reporting.summarize([], findings)

    if args.format == "json":
        _write_out(reporting.render_json(report), args.out)
    elif args.format == "jsonl":
        _write_out(reporting.render_jsonl(report), args.out)
    else:
        _write_out(reporting.render_text(report), args.out)
    return 1 if any(f.severity in ("critical", "high") for f in findings) else 0


def cmd_list_probes(args):
    for p in probes.load_probes():
        print("%-7s [%-8s] %-8s %s" % (p.id, p.suite[:8], p.severity, p.name))
        print("        owasp: %s%s" % (", ".join(p.owasp),
              ("  atlas: " + ", ".join(p.atlas)) if p.atlas else ""))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="atlasprobe",
        description="AI security testing harness: LLM prompt probes + MCP static "
                    "scanner. Findings mapped to OWASP LLM Top 10. Stdlib only.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="run the probe suite against a target")
    p_scan.add_argument("--adapter", default="mock-vulnerable",
                        choices=["mock-vulnerable", "mock-safe", "openai", "ollama"],
                        help="target adapter (default: mock-vulnerable, offline demo)")
    p_scan.add_argument("--base-url", help="target base URL (openai/ollama)")
    p_scan.add_argument("--model", help="model name (openai/ollama)")
    p_scan.add_argument("--api-key-env", default="ATLASPROBE_API_KEY",
                        help="env var holding the API key (default ATLASPROBE_API_KEY)")
    p_scan.add_argument("--system-prompt", help="system prompt under test, if any")
    p_scan.add_argument("--suites", help="comma-separated: %s" % ",".join(probes.SUITES))
    p_scan.add_argument("--workers", type=int, default=4)
    p_scan.add_argument("--format", default="text", choices=["text", "json", "jsonl"])
    p_scan.add_argument("--out", help="write report to file")
    p_scan.set_defaults(func=cmd_scan)

    p_mcp = sub.add_parser("mcp-scan", help="static scan of an MCP server config/code tree")
    p_mcp.add_argument("--path", required=True, help="directory to scan")
    p_mcp.add_argument("--format", default="text", choices=["text", "json", "jsonl"])
    p_mcp.add_argument("--out", help="write report to file")
    p_mcp.set_defaults(func=cmd_mcp_scan)

    p_list = sub.add_parser("list-probes", help="list the built-in probe corpus")
    p_list.set_defaults(func=cmd_list_probes)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        # No subcommand: run the offline demo so `atlasprobe` does something useful.
        args = parser.parse_args(["scan"] + (argv or []))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
