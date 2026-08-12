#!/usr/bin/env python3
"""Pull structured facts out of the control plane console HTML, for demo scripts.

The console renders server-side HTML with no JSON mirror, so a demonstration script has
to read the same pages an operator would. Kept here rather than inline in bash so the
extraction is not sensitive to how the markup happens to wrap.
"""
import html
import re
import sys


def cells(row):
    return [html.unescape(re.sub(r"<[^>]*>", " ", c)).strip()
            for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]


def rows(doc):
    body = re.search(r"<tbody>(.*?)</tbody>", doc, re.S)
    if not body:
        return []
    return [cells(r) for r in re.findall(r"<tr>(.*?)</tr>", body.group(1), re.S)]


def main():
    what = sys.argv[1]
    doc = sys.stdin.read()

    if what == "audit":
        for c in rows(doc):
            if len(c) >= 5:
                print(f"{c[1]:<11} {c[2]:<5} {c[3][:46]:<46} {c[4][:28]}")

    elif what == "versions":
        for c in rows(doc):
            if len(c) >= 4:
                print(f"{c[0]:<18} {c[1]:<10} {c[2]:<9} {c[3]}")

    elif what == "candidates":
        for m, t in re.findall(
            r'name="m\.\d+" value="([^"]*)"[\s\S]*?name="t\.\d+" value="([^"]*)"', doc
        ):
            print(f"{m:<6} {html.unescape(t)}")

    elif what == "mode":
        for m in re.findall(r'<div class="note (?:warn|ok|bad)">(.*?)</div>', doc, re.S):
            text = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]*>", "", m))).strip()
            if text:
                print(text)
                break

    elif what == "lint":
        for m in re.findall(r"<div>(rule `[^<]*)</div>", doc):
            print(html.unescape(re.sub(r"\s+", " ", m)).strip())

    elif what == "spec":
        body = re.search(r"<tbody>(.*?)</tbody>", doc, re.S)
        for row in re.findall(r"<tr>(.*?)</tr>", body.group(1) if body else "", re.S):
            c = cells(row)
            if len(c) < 5:
                continue
            # The path cell carries annotations in nested divs; keep just the path.
            raw_path = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)[3]
            path = html.unescape(re.sub(r"<div.*", "", raw_path, flags=re.S)).strip()
            print(f"{c[1]:<12} {c[2]:<7} {path[:52]:<52} {c[4]}")

    elif what == "error":
        for m in re.findall(r'<div class="note bad">(.*?)</div>', doc, re.S):
            print(html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]*>", "", m))).strip())

    else:
        sys.exit(f"unknown extraction: {what}")


if __name__ == "__main__":
    main()
