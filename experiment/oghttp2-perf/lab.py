"""Scores versions of codec_lab against nghttp2 of the original build.

usage: lab.py [-r reps] [-m ms] [-p patterns] base=path/to/base [name=path[,runtime guard...] ...]

The first binary is the original build. It provides the nghttp2 arm, the original oghttp2 arm and an nghttp2 arm
against itself. Every further binary is measured with oghttp2, and with nghttp2 if --ng is given. The arms of one
repetition run back to back in a rotating order, and every ratio is taken within a repetition.
"""
import argparse, json, math, os, random, statistics, subprocess, sys


def run(binary, mode, library, *args):
    binary, *guards = binary.split(",")
    out = subprocess.run([binary, mode, library, *map(str, args)], capture_output=True, text=True, check=True,
                         env=os.environ | {"CODEC_LAB_GUARDS": ",".join(guards)})
    return json.loads(out.stdout)


def bootstrap(samples, statistic, rounds=2000):
    """95% interval of a statistic of the repetitions."""
    rng = random.Random(1)
    values = sorted(statistic([rng.randrange(samples) for _ in range(samples)]) for _ in range(rounds))
    return values[int(rounds * 0.025)], values[int(rounds * 0.975) - 1]


def geomean(x):
    return math.exp(statistics.fmean(map(math.log, x)))


def score(arms, floor, reference, name, patterns, metric, reps):
    """Returns {pattern: (factor, low, high)} and the same for the geometric mean. Above 1 is cheaper than nghttp2."""
    def factor(pattern, picked):
        return statistics.median(
            (arms[reference][i][pattern][metric] - floor[i][pattern][metric])
            / (arms[name][i][pattern][metric] - floor[i][pattern][metric]) for i in picked)
    every = range(reps)
    result = {p: (factor(p, every), *bootstrap(reps, lambda s, p=p: factor(p, s), 400)) for p in patterns}
    total = lambda s: geomean(factor(p, s) for p in patterns)
    return result, (total(every), *bootstrap(reps, total, 400))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-r", "--reps", type=int, default=5)
    parser.add_argument("-m", "--ms", type=float, default=20)
    parser.add_argument("-p", "--patterns", default="")
    parser.add_argument("--ng", action="store_true", help="also measure nghttp2 of the other binaries")
    parser.add_argument("--fast", action="store_true", help="leave out the control and the original oghttp2")
    parser.add_argument("-o", "--out", help="write the raw measurements")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the totals")
    parser.add_argument("binaries", nargs="+")
    options = parser.parse_args()
    binaries = dict(b.split("=", 1) for b in options.binaries)
    base = next(iter(binaries))
    plan = {f"{base}:ng": (binaries[base], "ng")}
    if not options.fast:
        plan |= {f"{base}:ng again": (binaries[base], "ng"), f"{base}:og": (binaries[base], "og")}
    for name in list(binaries)[1:]:
        plan[f"{name}:og"] = (binaries[name], "og")
        if options.ng:
            plan[f"{name}:ng"] = (binaries[name], "ng")
    arms = {name: [] for name in plan}
    floor = []
    extra = [options.patterns] if options.patterns else []
    for rep in range(options.reps):
        floor.append(run(binaries[base], "cpu", "none", options.ms, *extra))
        names = list(plan)
        names = names[rep % len(names):] + names[:rep % len(names)]
        for name in names if rep % 2 == 0 else reversed(names):
            arms[name].append(run(*plan[name][:1], "cpu", plan[name][1], options.ms, *extra))
    if options.out:
        json.dump({"floor": floor, "arms": arms}, open(options.out, "w"))

    patterns = list(floor[0])
    reference = f"{base}:ng"
    others = [n for n in plan if n != reference]
    tables = {metric: {n: score(arms, floor, reference, n, patterns, metric, options.reps) for n in others}
              for metric in ("cycles", "instructions")}
    for metric in tables:
        print(f"\n{metric}: how many times cheaper than {reference}, harness subtracted, [95% interval]")
        print(f"{'pattern':21}{'ng ' + metric[:6]:>11}" + "".join(f"{n:>22}" for n in others))
        for p in [] if options.quiet else patterns:
            cost = statistics.median(arms[reference][i][p][metric] - floor[i][p][metric] for i in range(options.reps))
            print(f"{p:21}{cost:11.0f}" + "".join(
                "{:>7.2f} [{:.2f},{:.2f}]".format(*tables[metric][n][0][p]).rjust(22) for n in others))
        print(f"{'geometric mean':32}" + "".join(
            "{:>7.3f} [{:.3f},{:.3f}]".format(*tables[metric][n][1]).rjust(22) for n in others))

    print("\nallocations per request and bytes allocated per request")
    for p in [] if options.quiet else patterns:
        print(f"{p:21}" + "".join(f"{n}: {arms[n][0][p]['allocs']:.0f} / {arms[n][0][p]['alloc_bytes'] / 1000:.1f}k".rjust(30)
                                  for n in plan if "again" not in n))


if __name__ == "__main__":
    main()
