"""Prints the Markdown tables of README.md from the raw data in results/.

usage: tables.py [results directory]
"""
import json, pathlib, statistics, sys

from lab import bootstrap, geomean, score

# The versions in the order of the columns. "both" has both optional settings on.
TITLES = {"base-og": "original oghttp2", "new": "oghttp2", "both": "oghttp2, both settings on", "new-ng": "nghttp2, new build"}

results = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "results")


def cell(value, low, high, digits=2):
    return f"{value:.{digits}f} [{low:.{digits}f}, {high:.{digits}f}]"


def table(header, rows):
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def codec():
    data = json.load(open(results / "codec.json"))
    floor, arms = data["floor"], data["arms"]
    reps, patterns, reference = len(floor), list(floor[0]), "base:ng"
    columns = list(zip(("base:og", "new:og", "both:og", "new:ng"), TITLES.values()))
    scores = {arm: score(arms, floor, reference, arm, patterns, "cycles", reps) for arm, _ in columns}
    cost = lambda p: statistics.median(arms[reference][i][p]["cycles"] - floor[i][p]["cycles"] for i in range(reps))
    rows = [[p, f"{cost(p):,.0f}"] + [cell(*scores[arm][0][p]) for arm, _ in columns] for p in patterns]
    rows.append(["**geometric mean**", ""] + [f"**{cell(*scores[arm][1])}**" for arm, _ in columns])
    print(f"Codec, {reps} repetitions: how many times fewer cycles than nghttp2 of the original build\n")
    table(["pattern", "nghttp2, cycles"] + [title for _, title in columns], rows)
    control = score(arms, floor, reference, "base:ng again", patterns, "cycles", reps)[1]
    print(f"Control, nghttp2 against itself: {cell(*control, 3)}\n")
    for name, old, new in (("oghttp2", "base:og", "new:og"), ("nghttp2", "base:ng", "new:ng")):
        ratios, total = score(arms, floor, old, new, patterns, "cycles", reps)
        worst = min(patterns, key=lambda p: ratios[p][1])
        print(f"{name}, original build against new build: {cell(*total)}, lowest bound {cell(*ratios[worst])} ({worst})\n")
    allocations = lambda arm: geomean(arms[arm][0][p]["allocs"] + 1 for p in patterns)
    print("Allocations per request, geometric mean: " +
          ", ".join(f"{arm} {allocations(arm):.0f}" for arm in [reference] + [arm for arm, _ in columns]) + "\n")


def end_to_end():
    data = json.load(open(results / "e2e.json"))["results"]
    for metric, unit in (("cycles", "k cycles"), ("instructions", "k instructions")):
        by_scenario = data[metric]
        scenarios = list(by_scenario)
        reference, arms = "base-ng", list(TITLES)
        reps = len(by_scenario[scenarios[0]][reference])
        ratio = lambda s, a, picked: statistics.median(by_scenario[s][reference][i] / by_scenario[s][a][i] for i in picked)
        every = range(reps)
        rows = [[s, f"{statistics.median(by_scenario[s][reference]):,.1f}"] +
                [cell(ratio(s, a, every), *bootstrap(reps, lambda p, s=s, a=a: ratio(s, a, p))) for a in arms]
                for s in scenarios]
        total = lambda a, picked: geomean(ratio(s, a, picked) for s in scenarios)
        rows.append(["**geometric mean**", ""] +
                    [f"**{cell(total(a, every), *bootstrap(reps, lambda p, a=a: total(a, p)))}**" for a in arms])
        print(f"End to end, {metric}, {reps} repetitions: how many times cheaper than {reference}\n")
        table(["scenario", f"nghttp2, {unit} per request"] + list(TITLES.values()), rows)


def memory():
    read = lambda name: json.load(open(results / f"memory_{name}.json"))
    reference, versions = read("base_ng"), {name: read(name) for name in ("base_og", "new_og", "both_og", "new_ng")}
    rows = [[case, f"{reference[case]:,}"] + [f"{v[case]:,} ({reference[case] / v[case]:.1f}x)" for v in versions.values()]
            for case in reference]
    rows.append(["**geometric mean**", ""] +
                [f"**{geomean(reference[c] / v[c] for c in reference):.2f}x**" for v in versions.values()])
    print("Live heap of the codec in bytes\n")
    table(["state", "nghttp2"] + list(TITLES.values()), rows)


for part in (codec, memory, end_to_end):
    try:
        part()
    except FileNotFoundError as error:
        print(f"({part.__name__}: no {pathlib.Path(error.filename).name})\n")
