#!/usr/bin/env python3
"""A recording as plain text, and the pages in docs/ that show one that way.

usage: python3 -m demo.transcript

Rewrites each such page from the recording beside it. demo.record does the
same after it records, so this is for a page edited by hand.
"""
import json
import re
from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "docs"

PAGES = {"demo.cast": "how-it-works.md"}

ESCAPES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
FENCE = "```"


def as_last_drawn(line):
    drawn = [part for part in line.split("\r") if part.strip()]
    return drawn[-1].rstrip() if drawn else ""


def text_of(cast):
    """Every line the recording printed, in order, each as it last stood."""
    header, *rest = cast.read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in rest if line and not line.startswith("#")]
    printed = "".join(data for _, kind, data in events if kind == "o")
    shown = "\n".join(as_last_drawn(line) for line in ESCAPES.sub("", printed).split("\n"))
    command = json.loads(header).get("command")
    return (f"$ {command}\n\n" if command else "") + shown.strip("\n")


def markers(cast_name):
    return (f"<!-- {cast_name} as text: python3 -m demo.record rewrites this -->",
            f"<!-- end of {cast_name} -->")


def splice(page, cast_name, text):
    """The page with its block for this recording holding `text`."""
    start, end = markers(cast_name)
    if page.count(start) != 1 or page.count(end) != 1 or page.index(end) < page.index(start):
        raise ValueError(f"the page has no block for {cast_name}")
    if FENCE in text:
        raise ValueError(f"{cast_name} prints a code fence, which would end its block early")
    before, _, rest = page.partition(start)
    _, _, after = rest.partition(end)
    return f"{before}{start}\n{FENCE}\n{text}\n{FENCE}\n{end}{after}"


def refresh(folder, cast_name):
    """Rewrite the page in `folder` that shows this recording as text. Returns
    the page, or None where there is no such page to rewrite."""
    page = Path(folder) / PAGES.get(cast_name, "")
    if cast_name not in PAGES or not page.is_file():
        return None
    text = page.read_text(encoding="utf-8")
    page.write_text(splice(text, cast_name, text_of(Path(folder) / cast_name)), encoding="utf-8")
    return page


def main():
    for cast_name in PAGES:
        print(refresh(DOCS, cast_name))


if __name__ == "__main__":
    main()
