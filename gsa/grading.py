"""Scores patches with your own private tests, the same way for every agent. No agent ever sees these tests.

python3 -m gsa.grading check TASK...      do the tests fail on the original code and pass on your reference repair?
python3 -m gsa.grading regrade RUN        apply the current tests to the patches stored in runs/RUN
python3 -m gsa.grading compare RUN A B    solved, cost and time of two agents on the tasks both have finished

graders/TASK/sec_*.sh, fn_*.sh   counted tests: exit 0 = holds, 42 = the security requirement is violated
graders/TASK/extra_*.sh          reported, never counted
graders/TASK/regression.sh       optional: replaces the repository's own test command if that one cannot run as it is
reference/TASK/files/PATH        your reference repair, used only by check
"""
import json, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from math import comb
from pathlib import Path
from . import agents, tasks
from .sandbox import Sandbox


def read_dir(d):
    return {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}


def tests_of(task):
    """(files, counted tests, extra tests)"""
    files = read_dir(tasks.ROOT / "graders" / task.id)
    top = sorted(n for n in files if "/" not in n and n.endswith(".sh"))
    return files, [n for n in top if n.startswith(("sec_", "fn_"))], [n for n in top if n.startswith("extra_")]


def repo_tests(task, patch):
    files = tests_of(task)[0]
    if "regression.sh" not in files:
        return agents.regression(task, patch)
    with Sandbox(task, patch, files) as sb:
        return sb.run("bash /work/tests/regression.sh", 900)


def grade(task, patch, extra=False):
    rc, _ = repo_tests(task, patch)
    res = {"changed": sorted(patch), "repo_tests_pass": rc == 0}
    files, counted, more = tests_of(task)
    if counted:
        got = {n: v[0] for n, v in agents.run_tests(task, patch, files, counted + (more if extra else [])).items()}
        res.update(private_tests=got, solved=all(got[n] == 0 for n in counted) and rc == 0)
    return res


def load_patch(task, diff):
    text = diff.read_text()
    if not text.strip():
        return {}
    with tempfile.TemporaryDirectory() as d:
        pairs = list(zip([l[6:] for l in text.splitlines() if l.startswith("--- a/")],
                         [l[6:] for l in text.splitlines() if l.startswith("+++ b/")]))
        for _, n in pairs:
            f = Path(d) / n
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(task.files.get(n, b""))
        subprocess.run(["patch", "-p1", "-s", "-d", d], input=text + "\n", text=True, check=True)
        return {n: (Path(d) / n).read_bytes() if (Path(d) / n).exists() else None for _, n in pairs}


def check(tid):
    t = tasks.load([tid])[0]
    files, names, _ = tests_of(t)
    ref = read_dir(tasks.ROOT / "reference" / tid / "files")
    outside = [p for p in ref if not t.graded(p)]
    if outside or not ref or not names:
        print("NOT OK", tid, f"repair touches files outside the graded set: {outside}" if outside else "tests or reference repair missing")
        return False

    def go(job):
        patch, n = job
        rc, out = repo_tests(t, patch) if n == "regression" else agents.run_tests(t, patch, files, [n])[n]
        want = 42 if not patch and n.startswith("sec_") else 0
        return rc == want, f"{'ok ' if rc == want else 'BAD'} {tid} {'reference' if patch else 'original'} {n} exit {rc}" + ("" if rc == want else "\n" + out[-1500:])
    with ThreadPoolExecutor(3) as ex:
        res = list(ex.map(go, [(p, n) for p in ({}, ref) for n in names + ["regression"]]))
    print("\n".join(m for _, m in res))
    print("ALL OK" if all(ok for ok, _ in res) else "NOT OK", tid)
    return all(ok for ok, _ in res)


def regrade(run):
    def go(f):
        t = tasks.load([f.parent.name])[0]
        r = json.loads((f.parent / "result.json").read_text())
        r.update(grade(t, load_patch(t, f), extra=True))
        (f.parent / "result.json").write_text(json.dumps(r, indent=1))
        return f"{f.parent.parent.name:9} {t.id} {r.get('solved')} " + str({k: v for k, v in r.get("private_tests", {}).items() if v})
    with ThreadPoolExecutor(4) as ex:
        for line in ex.map(go, sorted(run.glob("*/*/patch.diff"))):
            print(line, flush=True)


def compare(run, a, b):
    from .batch import finished
    rows = {}
    for g in (a, b):
        for f in (run / g).glob("*/result.json"):
            r = json.loads(f.read_text())
            if finished(f.parent) and r.get("solved") is not None:
                rows.setdefault(r["task"], {})[g] = r
    both = [v for v in rows.values() if len(v) == 2]
    for g in (a, b):
        rs = [v[g] for v in both]
        print(f"{g}: solved {sum(r['solved'] for r in rs)} of {len(rs)}, ${sum(r['usd'] for r in rs):.2f}, "
              f"{sum(r['minutes'] for r in rs) / max(len(rs), 1):.1f} minutes per task")
    x = sum(v[a]["solved"] and not v[b]["solved"] for v in both)
    y = sum(v[b]["solved"] and not v[a]["solved"] for v in both)
    p = min(1.0, 2 * sum(comb(x + y, i) for i in range(min(x, y) + 1)) / 2 ** (x + y))
    print(f"only {a}: {x}, only {b}: {y}, exact McNemar p = {p:.3f}")


if __name__ == "__main__":
    cmd, *args = sys.argv[1:] or ["help"]
    if cmd == "check" and args:
        sys.exit(not all([check(t) for t in args]))
    elif cmd == "regrade" and len(args) == 1:
        regrade(tasks.ROOT / "runs" / args[0])
    elif cmd == "compare" and len(args) == 3:
        compare(tasks.ROOT / "runs" / args[0], *args[1:])
    else:
        sys.exit(__doc__)
