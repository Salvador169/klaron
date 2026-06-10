"""Run Klaron against a fake, in-memory AWS account — no real AWS needed.

Thin wrapper around the same logic behind `klaron demo`. Prints a NIS2 + ISO
27001 report and writes it to demo-report.md.

    python examples/demo.py

Requires the demo extra (moto):  pip install -e ".[demo]"
"""

from __future__ import annotations

from pathlib import Path

from klaron.demo import run_demo
from klaron.report import markdown


def main() -> None:
    report = markdown.render(run_demo())
    print(report)
    out = Path("demo-report.md")
    out.write_text(report)
    print(f"\n[written to {out.resolve()}]")


if __name__ == "__main__":
    main()
