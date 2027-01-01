"""Builds report.html, one page about both rounds of the oghttp2 work.

The numbers come from results/ and ../oghttp2-cpu/results/, the list of changes from CHANGES.md and the rest of the
text from report_template.html.

Run: python3 report.py
"""
import decimal
import html
import json
import pathlib
import re
import statistics
import subprocess

from lab import bootstrap, geomean, score

ROOT = pathlib.Path(__file__).resolve().parent
RESULTS = ROOT / "results"
FIRST_ROUND = ROOT.parent / "oghttp2-cpu" / "results"

# Arms in drawing order: key in the raw data, CSS class and name.
ARMS = (("old", "original oghttp2"), ("new", "patched oghttp2"), ("both", "patched, both settings on"))

SCENARIOS = {
    "headers": "Requests without a body",
    "unary": "Unary gRPC, 1 KB response",
    "issue_40070": "Issue #40070: 4 KB user agent",
    "many_headers": "50 headers of 128 bytes each way",
    "browser": "Browser page with cookies, 30 KB",
    "server_stream": "Server streaming, 100 small messages",
    "client_stream": "Client streaming, 100 small messages",
    "download": "Download, 1 MB",
    "upload": "Upload, 1 MB",
    "mixed": "Mix of all of these",
}
PATTERNS = {
    "minimal": "Smallest possible request",
    "headers": "Requests without a body",
    "headers_100_streams": "Requests without a body, 100 streams",
    "rest": "REST call, 2 KB JSON",
    "unary": "Unary gRPC, 1 KB response",
    "unary_100_streams": "Unary gRPC, 100 streams",
    "mesh": "Service mesh, 12 more headers",
    "browser": "Browser page with cookies, 30 KB",
    "issue_40070": "Issue #40070: 4 KB user agent",
    "many_headers": "50 headers of 128 bytes each way",
    "server_stream": "Server streaming, 100 small messages",
    "client_stream": "Client streaming, 100 small messages",
    "bidi": "50 messages each way, in turns",
    "download": "Download, 1 MB",
    "upload": "Upload, 1 MB",
    "download_64k_window": "Download through a 64 KB window",
    "new_connections": "One request per connection",
    "cancel": "Response cancelled after 16 KB",
}
STATES = {
    "idle_new_server": "New connection, server",
    "idle_new_client": "New connection, client",
    "idle_used_server": "Used idle connection, server",
    "idle_used_client": "Used idle connection, client",
    "open_stream_server": "Open stream, server",
    "open_stream_client": "Open stream, client",
    "streaming_server": "Stream with data, server",
    "streaming_client": "Stream with data, client",
}
AREAS = {1: "Logging", 2: "Codec", 3: "QUICHE", 4: "QUICHE", 5: "Reports", 6: "Buffers", 7: "Buffers", 8: "Header map",
         9: "Header map", 10: "Connection manager", 11: "Timers", 12: "Common code", 13: "QUICHE", 14: "Codec",
         15: "Codec", 16: "Codec", 17: "Reports"}
FIRST_ROUND_CHANGES = range(1, 7)
CHANGES_IN_BEHAVIOUR = (3, 13, 14)
OFF_BY_DEFAULT = (15, 16)


def text(value):
    return html.escape(str(value), quote=True)


def rounded(value):
    """Rounds 2.025 to 2.03, unlike the format of a float."""
    return str(decimal.Decimal(repr(value)).quantize(decimal.Decimal("0.01"), decimal.ROUND_HALF_UP))


def times(value):
    return f"{rounded(value)}x"


def span(low, high):
    return f"{rounded(low)} to {rounded(high)}"


# ---- Raw data ----


def end_to_end():
    """Returns {arm: ({scenario: (factor, low, high)}, total)} in cycles, and the same for CPU time."""
    data = json.loads((RESULTS / "e2e.json").read_text())["results"]
    names = {"old": "base-og", "new": "new", "both": "both", "nghttp2": "new-ng"}

    def factors(metric, arm):
        cells = data[metric]
        reps = len(cells["unary"]["base-ng"])
        ratio = lambda s, picked: statistics.median(cells[s]["base-ng"][i] / cells[s][arm][i] for i in picked)
        every = range(reps)
        rows = {s: (ratio(s, every), *bootstrap(reps, lambda p, s=s: ratio(s, p))) for s in cells}
        total = lambda picked: geomean(ratio(s, picked) for s in cells)
        return rows, (total(every), *bootstrap(reps, total))

    return {key: factors("cycles", arm) for key, arm in names.items()}


def codec():
    data = json.loads((RESULTS / "codec.json").read_text())
    floor, arms = data["floor"], data["arms"]
    names = {"old": "base:og", "new": "new:og", "both": "both:og", "nghttp2": "new:ng"}
    return {key: score(arms, floor, "base:ng", arm, list(floor[0]), "cycles", len(floor)) for key, arm in names.items()}


def codec_memory():
    read = lambda name: json.loads((RESULTS / f"memory_{name}.json").read_text())
    return {"nghttp2": read("base_ng"), "old": read("base_og"), "new": read("new_og"), "both": read("both_og")}


def proxy_memory():
    """Returns {state: {arm: bytes}} for the whole Envoy process."""
    names = {"base-ng": "nghttp2", "base-og": "old", "new": "new", "both": "both"}
    rows = {}
    for line in (RESULTS / "e2e_memory.txt").read_text().splitlines():
        state = "idle" if line.startswith("idle") else "stream"
        found = re.findall(r"([\w-]+) (\d+) bytes", line)
        rows[state] = {names[arm]: int(size) for arm, size in found if arm in names}
    return rows


def ablation():
    """Returns {step: percent more cycles without it}."""
    line = next(l for l in (RESULTS / "ablation.txt").read_text().splitlines() if l.startswith("geometric mean"))
    steps = ("all", "predict", "parts", "words", "whole", "immediate", "zerocopy", "pool", "inline", "ring")
    factors = dict(zip(steps, map(float, re.findall(r"([\d.]+) \[", line))))
    return {step: (factors["all"] / factor - 1) * 100 for step, factor in factors.items()}


def hpack():
    def read(name):
        rows = re.findall(r"^(.+?)\s+encode\s+(\d+).*?decode\s+(\d+)", (RESULTS / name).read_text(), re.M)
        return {block: (int(encode), int(decode)) for block, encode, decode in rows}

    return read("upstream_hpack.cpu.txt"), read("hpack_final.cpu.txt")


def first_round():
    """Returns {scenario: {arm: (percent, low, high)}} for CPU time in the whole proxy after the first round."""
    change = r"(\w+) ([+-][\d.]+)% \[([+-][\d.]+),([+-][\d.]+)\]"
    rows = {}
    for name in ("e2e_patterns.txt", "e2e_issue_40070.txt"):
        section = (FIRST_ROUND / name).read_text().split("\nuser\n")[0]
        for line in section.splitlines()[1:]:
            rows[line.split()[0]] = {arm: tuple(map(float, v)) for arm, *v in re.findall(change, line)}
    return rows


# ---- Charts. They are plain HTML, so that they need no script and adapt to the width. ----


def tip(title, rows):
    return f"data-tip='{text(json.dumps([title, rows]))}'"


def table(header, rows):
    head = "".join(f"<th>{cell}</th>" for cell in header)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return (f'<div class="scroll"><table class="num"><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div>")


def numbers(content):
    return f'<details class="numbers"><summary>Show the numbers</summary>{content}</details>'


def legend(arms):
    keys = "".join(f'<span><b class="key {css}"></b>{name}</span>' for css, name in arms)
    return f'<div class="legend">{keys}<span><b class="key ref"></b>nghttp2, original build</span></div>'


def dot_chart(results, labels, low, high, ticks, total_label):
    """One row per kind of traffic with a dot and an interval per arm. nghttp2 is the line at 1x."""
    at = lambda value: f"{(value - low) / (high - low) * 100:.2f}%"
    grid = "".join(f'<i class="{"ref" if t == 1 else "grid"}" style="left:{at(t)}"></i>' for t in ticks)
    rows = [(total_label, None, {css: results[css][1] for css, _ in ARMS})]
    order = sorted(labels, key=lambda name: -results["new"][0][name][0])
    rows += [(labels[name], name, {css: results[css][0][name] for css, _ in ARMS}) for name in order]
    body = []
    for label, name, arms in rows:
        marks, tips = [], []
        for css, arm_name in ARMS:
            mid, lo, hi = arms[css]
            assert low <= lo and hi <= high, (label, css, lo, hi)
            marks.append(f'<b class="range {css}" style="left:{at(lo)};width:{(hi - lo) / (high - low) * 100:.2f}%"></b>'
                         f'<b class="dot {css}" style="left:{at(mid)}"></b>')
            tips.append([css, times(mid), arm_name, span(lo, hi)])
        spoken = "; ".join(f"{t[2]} {t[1]}" for t in tips)
        title = f"{label} ({name})" if name else label
        body.append(f'<div class="row{"" if name else " total"}" tabindex="0" role="img" '
                    f'aria-label="{text(label)}: {text(spoken)}" {tip(title, tips)}>'
                    f'<span class="label">{text(label)}</span><span class="plot">{grid}{"".join(marks)}</span>'
                    f'<span class="value">{times(arms["new"][0])}</span></div>')
    axis = "".join(f'<span style="left:{at(t)}">{t:g}x</span>' for t in ticks)
    chart = (f'<div class="dots"><div class="row axis"><span class="label"></span><span class="plot">{axis}</span>'
             f'<span class="value">patched</span></div>{"".join(body)}</div>')
    cell = lambda v: f"{times(v[0])} <small>{span(v[1], v[2])}</small>"
    numbers_table = table(["traffic"] + [name for _, name in ARMS] + ["nghttp2, new build"],
                          [[f"{text(label)}" + (f" <code>{name}</code>" if name else "")] +
                           [cell(arms[css]) for css, _ in ARMS] +
                           [cell(results["nghttp2"][0][name] if name else results["nghttp2"][1])]
                           for label, name, arms in rows])
    return legend(ARMS) + chart + numbers(numbers_table)


def bars(rows, unit, limit=None):
    """rows: (label, CSS class, value, printed value). The longest bar stands for `limit`, by default the largest value."""
    limit = limit or max(row[2] for row in rows)
    return '<div class="bars">' + "".join(
        f'<div class="bar"><span class="label">{text(label)}</span><span class="track"><b class="{css}" '
        f'style="width:{value / limit * 100:.2f}%"></b><span class="value">{printed}{unit}</span></span></div>'
        for label, css, value, printed in rows) + "</div>"


def memory_bars(sizes):
    names = (("nghttp2", "nghttp2"), ) + ARMS
    return bars([(name, css, sizes[css], f"{sizes[css] / 1000:.1f}") for css, name in names], " KB")


def chips(numbers_of_changes):
    links = "".join(f'<a class="chip" href="#change-{n}">{n}</a>' for n in numbers_of_changes)
    return f'<span class="chips">{links}</span>'


def ladder():
    """The progress of both rounds: one row per measured version, with a line for CPU and one for memory."""
    steps = []
    for group in json.loads((RESULTS / "progress.json").read_text())["groups"]:
        steps.append({"title": group["title"], "cpu": None, "memory": None})
        steps += group["steps"]
    limits = {"cpu": (0.5, 3.3, (1, 2, 3)), "memory": (0.5, 4.5, (1, 2, 3, 4))}

    def centers(metric):
        low, high, _ = limits[metric]
        known = {i: (s[metric][0] if metric == "cpu" else s[metric]) for i, s in enumerate(steps) if s[metric] is not None}
        points = []
        for i in range(len(steps)):
            if i < min(known):
                points.append(None)
                continue
            before = max(k for k in known if k <= i)
            after = min(k for k in known if k >= i)
            share = 0 if after == before else (i - before) / (after - before)
            points.append((known[before] + share * (known[after] - known[before]) - low) / (high - low) * 100)
        return points

    lines = {metric: centers(metric) for metric in limits}

    def panel(metric, i):
        low, high, ticks = limits[metric]
        at = lambda value: f"{(value - low) / (high - low) * 100:.2f}%"
        x = lines[metric]
        points = []
        if x[i] is not None:
            points.append((x[i], 50))
            if i > 0 and x[i - 1] is not None:
                points.insert(0, ((x[i - 1] + x[i]) / 2, 0))
            if i < len(steps) - 1:
                points.append(((x[i] + x[i + 1]) / 2, 100))
        drawn = " ".join(f"{a:.2f},{b}" for a, b in points)
        grid = "".join(f'<i class="{"ref" if t == 1 else "grid"}" style="left:{at(t)}"></i>' for t in ticks)
        value = steps[i][metric]
        mark, printed = "", ""
        if value is not None:
            mid, *interval = value if metric == "cpu" else [value]
            printed = times(mid)
            if interval:
                width = (interval[1] - interval[0]) / (high - low) * 100
                mark = f'<b class="range new" style="left:{at(interval[0])};width:{width:.2f}%"></b>'
            mark += f'<b class="dot new" style="left:{at(mid)}"></b>'
        return (f'<span class="num">{printed}</span><span class="plot">{grid}'
                '<svg viewBox="0 0 100 100" preserveAspectRatio="none" '
                f'aria-hidden="true"><polyline points="{drawn}"/></svg>{mark}</span>')

    axis = {metric: "".join(f'<span style="left:{(t - low) / (high - low) * 100:.2f}%">{t}x</span>' for t in ticks)
            for metric, (low, high, ticks) in limits.items()}
    out = [f'<div class="ladder"><div class="step head"><div class="what">Measured version</div><span class="num">CPU</span>'
           f'<span class="plot">{axis["cpu"]}</span><span class="num">Memory</span>'
           f'<span class="plot">{axis["memory"]}</span></div>']
    for i, step in enumerate(steps):
        if "title" in step:
            kind, what = " group", f'<h3>{text(step["title"])}</h3>'
        else:
            note = f'<small>{text(step["note"])}</small>' if "note" in step else ""
            kind = " dropped" if step.get("note", "").startswith("Dropped") else ""
            what = f'<span>{text(step["step"])} {chips(step["changes"])}</span>{note}'
        out.append(f'<div class="step{kind}"><div class="what">{what}</div>{panel("cpu", i)}{panel("memory", i)}</div>')
    return "".join(out) + "</div>"


# ---- Diagrams ----


def flow(*steps):
    """Two columns with the steps before and now. A step is a name, (name, None) if it is gone or (name, new name)."""
    steps = [(step, step) if isinstance(step, str) else step for step in steps]
    before = "".join(f'<b class="{"" if now == name else "gone"}">{name}</b>' for name, now in steps)
    after = "".join(f"<b>{now}</b>" if now else "<i></i>" for _, now in steps)
    spoken = f"Before: {', '.join(name for name, _ in steps)}. Now: {', '.join(now for _, now in steps if now)}."
    return (f'<div class="flow" role="img" aria-label="{spoken}"><div><span>Before</span>{before}</div>'
            f'<div class="now"><span>Now</span>{after}</div></div>')


def svg_chips(x, y, numbers_of_changes, centered=True):
    """Links to changes as SVG. `x` is the center or the left end."""
    widths = [24 if n < 10 else 30 for n in numbers_of_changes]
    if centered:
        x -= (sum(widths) + 5 * (len(widths) - 1)) / 2
    out = []
    for n, width in zip(numbers_of_changes, widths):
        out.append(f'<a href="#change-{n}"><title>Change {n}</title>'
                   f'<rect class="chip" x="{x:g}" y="{y}" width="{width}" height="22" rx="11"/>'
                   f'<text class="chip-text" x="{x + width / 2:g}" y="{y + 15.5}" text-anchor="middle">{n}</text></a>')
        x += width + 5
    return "".join(out)


def map_of_changes():
    """The path of a message through Envoy as one line, with the changes at their stops."""
    top, bottom = 150, 300
    receive = ((60, "Socket", ()), (235, "Buffers", (6, 7, 14, 15)), (425, "Frames", (3, 13, 16)),
               (605, "HPACK decoding", (13, )), (785, "Header checks", (3, 4, 13)), (950, "Header map", (8, 9)))
    send = ((950, "Header list", (2, 3)), (755, "HPACK encoding", (3, 13)), (560, "Frames", (3, 13, 14)),
            (365, "Buffers", (6, 7, 15)), (60, "Socket", ()))
    out = ['<svg class="map" viewBox="36 64 1060 322" role="img" aria-label="A message is received through socket, buffers, '
           'frames, HPACK decoding, header checks and header map, goes through connection manager, filters and router, and is '
           'sent through header list, HPACK encoding, frames, buffers and socket. Numbers show which change belongs to which '
           'stop.">',
           f'<path class="line" d="M60 {top}H985L1040 205V245L985 {bottom}H60"/>']
    for x, y, d in ((150, top, 1), (695, top, 1), (870, top, 1), (850, bottom, -1), (460, bottom, -1), (210, bottom, -1)):
        out.append(f'<path class="direction" d="M{x - 4 * d} {y - 5}l{5 * d} 5l{-5 * d} 5"/>')
    for stops, y, name_y, chip_y in ((receive, top, 122, 76), (send, bottom, 338, 352)):
        for x, name, numbers_of_changes in stops:
            kernel = " kernel" if name == "Socket" else ""
            anchor = "start" if kernel else "middle"
            out.append(f'<circle class="stop{kernel}" cx="{x}" cy="{y}" r="9"/>'
                       f'<text class="name" x="{x - 12 if kernel else x}" y="{name_y}" text-anchor="{anchor}">{name}</text>')
            out.append(svg_chips(x, chip_y, numbers_of_changes))
    out.append('<circle class="stop" cx="1040" cy="225" r="9"/>'
               '<text class="name" x="1016" y="212" text-anchor="end">Connection manager</text>'
               '<text class="hint" x="1016" y="232" text-anchor="end">then filters and router, unchanged</text>')
    out.append(svg_chips(951, 242, (10, 11), centered=False))
    out.append(f'<text class="lane" x="48" y="186">Receiving</text><text class="lane" x="48" y="278">Sending</text>'
               '<text class="hint" x="205" y="231">At every stop: cheaper log checks and constants</text>')
    out.append(svg_chips(532, 215, (1, 12), centered=False))
    return "".join(out) + "</svg>"


def map_upstream():
    """Which change needs which other one before it can go upstream."""
    nodes = {
        "slots": (10, 20, 280, "Slices on demand", "PR #50547, in review", (6, )),
        "small": (390, 20, 250, "Smaller buffers", "can follow right after", (7, )),
        "place": (10, 135, 280, "Headers created in place", "can go now", (9, )),
        "quiche": (10, 250, 280, "QUICHE patch", "has to land in google/quiche", (3, 4, 13)),
        "codec": (676, 135, 254, "Send at once, share payloads", "needs all three", (14, )),
        "settings": (974, 135, 136, "Two settings", "come last", (15, 16)),
    }
    height = 90
    out = ['<svg class="graph" viewBox="0 10 1120 410" role="img" aria-label="Change 6 is in review as PR 50547 and change 7 '
           'follows it. Change 14 needs change 7, change 9 and the QUICHE patch of changes 3, 4 and 13. Changes 15 and 16 come '
           'after 14. Changes 1, 2, 8, 10, 11 and 12 can go at any time.">'
           '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
           '<path d="M0 0L10 5L0 10z"/></marker></defs>']
    for path in ("M290 65H386", "M640 65H642L658 81V180H673", "M290 180H673", "M290 295H642L658 279V180H673",
                 "M930 180H970"):
        out.append(f'<path class="edge" d="{path}" marker-end="url(#arrow)"/>')
    for x, y, width, title, hint, numbers_of_changes in nodes.values():
        out.append(f'<rect class="node" x="{x}" y="{y}" width="{width}" height="{height}" rx="10"/>'
                   f'<text class="name" x="{x + 16}" y="{y + 27}">{title}</text>'
                   f'<text class="hint" x="{x + 16}" y="{y + 46}">{hint}</text>')
        out.append(svg_chips(x + 16, y + 57, numbers_of_changes, centered=False))
    out.append('<rect class="node free" x="10" y="362" width="1100" height="48" rx="10"/>'
               '<text class="name" x="26" y="391">Can go now, in any order</text>'
               '<text class="hint" x="222" y="391">verbose log check, header copies, header strings, referer, timers, '
               'constants</text>')
    out.append(svg_chips(790, 375, (1, 2, 8, 10, 11, 12), centered=False))
    return "".join(out) + "</svg>"


# ---- CHANGES.md ----


def inline(markdown):
    out = html.escape(markdown, quote=False)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", out)
    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', out)


def blocks(markdown):
    """Converts paragraphs and bullet lists, which is all that the sections of CHANGES.md have."""
    out = []
    for block in re.split(r"\n\s*\n", markdown.strip()):
        if block.startswith("- "):
            items = [" ".join(item.split()) for item in re.split(r"^- ", block, flags=re.M)[1:]]
            out.append("<ul>" + "".join(f"<li>{inline(item)}</li>" for item in items) + "</ul>")
        else:
            out.append(f"<p>{inline(' '.join(block.split()))}</p>")
    return "".join(out)


def size_of(commits):
    """Returns the added and removed lines of source code and tests."""
    total = {"code": [0, 0], "tests": [0, 0]}
    for commit in commits:
        shown = subprocess.run(["git", "show", "--numstat", "--format=", commit], cwd=ROOT, capture_output=True, text=True, check=True)
        for added, removed, path in (line.split("\t") for line in shown.stdout.splitlines()):
            kind = "tests" if path.startswith("test/") else "code"
            total[kind][0] += int(added)
            total[kind][1] += int(removed)
    return total


def changes():
    source = (ROOT / "CHANGES.md").read_text()
    rows = {}
    for number, commits, change, effect in re.findall(r"^\| (\d+) \| (.+?) \| (.+?) \| (.+?) \|$", source, re.M):
        rows[int(number)] = (re.findall(r"`([0-9a-f]{10})`", commits), change, effect)
    bodies = {}
    for section in re.split(r"^### ", source, flags=re.M)[1:]:
        heading, _, body = re.split(r"^## ", section, flags=re.M)[0].partition("\n")
        number, _, title = heading.partition(". ")
        bodies[int(number)] = (re.sub(r"`[0-9a-f]{10}`,? ?", "", title).strip(" :"), body)
    assert list(rows) == list(bodies) == list(AREAS), "the table and the sections of CHANGES.md differ"

    out = []
    for number, (commits, change, effect) in rows.items():
        title, body = bodies[number]
        earlier = number in FIRST_ROUND_CHANGES
        tags = ["first" if earlier else "second"]
        flags = ""
        if number in CHANGES_IN_BEHAVIOUR:
            tags.append("behaviour")
            flags = '<span class="flag">changes behaviour</span>'
        if number in OFF_BY_DEFAULT:
            tags.append("off")
            flags = '<span class="flag">off by default</span>'
        if AREAS[number] == "QUICHE":
            tags.append("quiche")
        size = size_of(commits)
        lines = f"+{size['code'][0]:,} \N{MINUS SIGN}{size['code'][1]:,} lines"
        if size["tests"][0]:
            lines += f", tests +{size['tests'][0]:,}"
        commands = "".join(f'<button type="button" class="copy" data-copy="git show {c}"><code>git show {c}</code>'
                           "<span>Copy</span></button>" for c in commits)
        hashes = commits[0] if len(commits) == 1 else f"{commits[0]} and {len(commits) - 1} more"
        effect = re.sub(r"\*\*(.+?)\*\*", r"\1", effect)
        change = re.sub(r",? \*\*off by default\*\*", "", change)
        out.append(
            f'<details class="change" id="change-{number}" data-tags="{" ".join(tags)}"><summary>'
            f'<span class="chip">{number}</span><span class="title"><strong>{inline(change)}</strong>'
            f'<span class="sub"><code>{hashes}</code> {AREAS[number]}{flags}</span></span>'
            f'<span class="effect">{inline(effect)}</span></summary>'
            f'<div class="body"><p class="commit">{inline(title)}</p>{blocks(body)}'
            f'<div class="commands">{commands}<span class="size">{lines}</span></div></div></details>')
    return "".join(out)


# ---- Page ----


def build():
    envoy, micro, memory, process = end_to_end(), codec(), codec_memory(), proxy_memory()
    without, (hpack_old, hpack_new), earlier = ablation(), hpack(), first_round()
    change_list = changes()

    def change_in_percent(value):
        middle, low, high = (f"{v:+.1f}%".replace("-", "\N{MINUS SIGN}") for v in value)
        return f"{middle} <small>{low} to {high}</small>"

    memory_total = {arm: geomean(memory["nghttp2"][s] / memory[arm][s] for s in STATES) for arm in ("old", "new", "both")}

    steps = (("Read complete header entries in one step", "whole"), ("Send without queueing", "immediate"),
             ("Do not copy large payloads", "zerocopy"), ("Decode long Huffman strings in three places", "parts"),
             ("Guess the next header table entry", "predict"), ("Check header characters eight at a time", "words"))
    values = {
        "ENVOY_NEW": times(envoy["new"][1][0]),
        "ENVOY_RANGE": span(*envoy["new"][1][1:]),
        "ENVOY_OLD": times(envoy["old"][1][0]),
        "ENVOY_BOTH": times(envoy["both"][1][0]),
        "ENVOY_NGHTTP2": times(envoy["nghttp2"][1][0]),
        "ENVOY_PERCENT": f"{(1 - 1 / envoy['new'][1][0]) * 100:.0f}%",
        "ENVOY_OLD_PERCENT": f"{(1 / envoy['old'][1][0] - 1) * 100:.0f}%",
        "CODEC_NEW": times(micro["new"][1][0]),
        "CODEC_RANGE": span(*micro["new"][1][1:]),
        "CODEC_OLD": times(micro["old"][1][0]),
        "CODEC_BOTH": times(micro["both"][1][0]),
        "CODEC_LOWEST": f"{min(v[0] for v in micro['new'][0].values()):.1f}",
        "CODEC_HIGHEST": f"{max(v[0] for v in micro['new'][0].values()):.1f}",
        "IDLE_NEW": f"{process['idle']['new'] / 1000:.1f} KB",
        "IDLE_NGHTTP2": f"{process['idle']['nghttp2'] / 1000:.1f} KB",
        "STREAM_NEW": f"{process['stream']['new'] / 1000:.1f} KB",
        "STREAM_NGHTTP2": f"{process['stream']['nghttp2'] / 1000:.1f} KB",
        "ENVOY_CHART": dot_chart(envoy, SCENARIOS, 0.8, 2.1, (1, 1.25, 1.5, 1.75, 2), "Average of all ten"),
        "CODEC_CHART": dot_chart(micro, PATTERNS, 0.5, 4, (1, 2, 3, 4), "Average of all 18"),
        "IDLE_BARS": memory_bars(process["idle"]),
        "STREAM_BARS": memory_bars(process["stream"]),
        "CODEC_MEMORY": table(
            ["state", "nghttp2", "original oghttp2", "patched oghttp2", "both settings on"],
            [[name] + [f"{memory[arm][s]:,}" for arm in ("nghttp2", "old", "new", "both")] for s, name in STATES.items()] +
            [["<strong>times less than nghttp2</strong>", ""] +
             [f"<strong>{times(memory_total[arm])}</strong>" for arm in ("old", "new", "both")]]),
        "CODEC_MEMORY_NEW": times(memory_total["new"]),
        "ABLATION": bars([(name, "new", without[key], f"+{without[key]:.0f}") for name, key in steps], "%"),
        "SIZES": "".join(
            f"<div><h4>{name}</h4>" +
            bars([("before", "old", old, f"{old:,}"), ("now", "new", new, f"{new:,}")], " bytes", 1096) + "</div>"
            for name, old, new in (("Empty buffer", 968, 248), ("Buffer with watermarks, two per stream", 1096, 376),
                                   ("Header entry", 288, 144))),
        "FLOW_READ": flow("Input", ("State machine", None), ("Copied strings", None), "Header map"),
        "FLOW_SEND": flow("Header map", ("Copied list", None), ("Queue", None), ("Send pass", None), "Frame", "Connection"),
        "FLOW_BODY": flow("Read buffer", ("Copy for the stream", "Reference"), "Filters"),
        "LADDER": ladder(),
        "MAP": map_of_changes(),
        "UPSTREAM": map_upstream(),
        "CHANGES": change_list,
        "HPACK": table(["header block", "encode, before", "now", "decode, before", "now"],
                       [[name] + [f"{version[name][i]:,}" for i in (0, 1) for version in (hpack_old, hpack_new)]
                        for name in hpack_old]),
        "FIRST_ROUND": table(["traffic", "original oghttp2", "after the first round"],
                             [[text(label)] + [change_in_percent(earlier[name][arm]) for arm in ("base_og", "new_og")]
                              for name, label in SCENARIOS.items()]),
    }
    page = (ROOT / "report_template.html").read_text()
    for name, value in values.items():
        assert f"{{{{{name}}}}}" in page, f"{name} is not used"
        page = page.replace(f"{{{{{name}}}}}", value)
    missing = re.findall(r"\{\{\w+\}\}", page)
    assert not missing, missing
    (ROOT / "report.html").write_text(page)
    print(f"report.html: {len(page) / 1000:.0f} KB")


if __name__ == "__main__":
    build()
