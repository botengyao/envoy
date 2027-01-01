"""Builds report.html from README.md and results/*.txt.

Run: uv run --with markdown python report.py
"""

import html
import pathlib
import re

import markdown

ROOT = pathlib.Path(__file__).resolve().parent
RESULTS = ROOT / "results"
CHANGE = r"([+-][\d.]+)% \[([+-][\d.]+),([+-][\d.]+)\]"


def parse_e2e(name):
    """Returns {pattern: {arm: (median, low, high)}} for user plus system time."""
    section = (RESULTS / name).read_text().split("\nuser\n")[0]
    rows = {}
    for line in section.splitlines()[1:]:
        arms = re.findall(r"(\w+) " + CHANGE, line)
        rows[line.split()[0]] = {arm: tuple(map(float, v)) for arm, *v in arms}
    return rows


def parse_codec():
    rows = {}
    for line in (RESULTS / "micro_patterns.txt").read_text().splitlines()[1:]:
        values = [tuple(map(float, v)) for v in re.findall(CHANGE, line)]
        if values:
            rows[line.split()[0]] = dict(zip(("base_og", "new_og", "new_ng"), values))
    return rows


def parse_latency():
    rows = {}
    for line in (RESULTS / "latency_issue_40070.txt").read_text().splitlines():
        if not line.strip():
            continue
        _, rate, _, percentile = line.split()[:4]
        arms = re.findall(r"(\w+) " + CHANGE, line)
        rows[f"{int(rate):,}/s {percentile}"] = {
            arm: tuple(map(float, v))
            for arm, *v in arms
        }
    return rows


def fmt(value):
    return f"{value:+.1f}%".replace("-", "\u2212")


def chart(title, note, rows, low, high, ticks):
    """Dot and interval per row; zero is the original nghttp2."""

    def x(value):
        return f"{(value - low) / (high - low) * 100:.2f}%"

    grid = "".join(
        f'<i class="{"zero" if t == 0 else "grid"}" style="left:{x(t)}"></i>' for t in ticks)
    body = []
    for name, arms in rows.items():
        marks, tips = [], []
        for arm, css, label in (("base_og", "old", "Original oghttp2"), ("new_og", "new",
                                                                         "Patched oghttp2")):
            mid, lo, hi = arms[arm]
            assert low <= lo and hi <= high, (name, arm)
            marks.append(
                f'<b class="bar {css}" style="left:{x(lo)};width:{(hi - lo) / (high - low) * 100:.2f}%">'
                f'</b><b class="dot {css}" style="left:{x(mid)}"></b>')
            tips.append(f"{label}|{css}|{fmt(mid)}|{fmt(lo)} to {fmt(hi)}")
        aria = "; ".join(f"{t.split('|')[0]} {t.split('|')[2]}, {t.split('|')[3]}" for t in tips)
        body.append(
            f'<div class="row" tabindex="0" role="img" aria-label="{html.escape(name)}: {aria}" '
            f'data-tip="{";".join(tips)}"><span class="name">{html.escape(name)}</span>'
            f'<span class="plot">{grid}{"".join(marks)}</span>'
            f'<span class="value">{fmt(arms["new_og"][0])}</span></div>')
    axis = "".join(
        f'<span style="left:{x(t)}">{"0" if t == 0 else fmt(t).replace(".0", "")}</span>'
        for t in ticks)
    return (
        f'<figure><figcaption><strong>{title}</strong><span>{note}</span></figcaption>'
        '<div class="legend"><span><b class="key old"></b>Original oghttp2</span>'
        '<span><b class="key new"></b>Patched oghttp2 (value shown)</span></div>'
        f'<div class="chart">{"".join(body)}'
        f'<div class="row axis"><span class="name"></span><span class="plot">{axis}</span>'
        '<span class="value"></span></div></div></figure>')


def ranked(rows):
    return dict(sorted(rows.items(), key=lambda item: item[1]["new_og"][0]))


def build():
    e2e = parse_e2e("e2e_patterns.txt")
    e2e["issue_40070"] = parse_e2e("e2e_issue_40070.txt")["issue_40070"]
    zero = "Change against the original nghttp2, which is the 0 line. Left is better. " \
        "Lines are 95% intervals."
    charts = [
        chart(
            "End to end: CPU time per request",
            zero + " issue_40070 shows its dedicated 31-repetition run; the 11-repetition run "
            "was inconclusive.", ranked(e2e), -12, 12, (-10, -5, 0, 5, 10)),
        chart(
            "Codec only: CPU time per round", zero, ranked(parse_codec()), -30, 40,
            (-20, 0, 20, 40)),
        chart(
            "Latency on the issue_40070 pattern at fixed rates", zero, parse_latency(), -10, 5,
            (-10, -5, 0, 5)),
    ]

    page = markdown.markdown((ROOT / "README.md").read_text(), extensions=["tables", "fenced_code", "toc"])
    charts_left = iter(charts)

    def table(match):
        text = f'<div class="scroll">{match.group(0)}</div>'
        if "patched oghttp2</th>" not in match.group(0):
            return text
        return f"{next(charts_left)}<details><summary>Show the numbers</summary>{text}</details>"

    page = re.sub(r"<table>.*?</table>", table, page, flags=re.S)
    assert next(charts_left, None) is None, "a result table is missing from README.md"

    nav = "".join(
        f'<a href="#{i}">{t}</a>' for i, t in re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', page))
    page = page.replace("</h1>", f"</h1><nav>{nav}</nav>", 1)
    template = (ROOT / "report_template.html").read_text()
    (ROOT / "report.html").write_text(template.replace("{{BODY}}", page))


if __name__ == "__main__":
    build()
