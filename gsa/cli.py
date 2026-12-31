"""python3 -m gsa.cli run --agent full --tasks real-09 --model google/gemini-4-neon --cap 3"""
import argparse, json, time, traceback
from concurrent.futures import ThreadPoolExecutor
from . import agents, tasks
from .gateway import Gateway
from .sandbox import diff_text


def ledger_totals(out):
    rows = [json.loads(l) for f in sorted(out.rglob("ledger.jsonl")) for l in f.read_text().splitlines()]
    by = {}
    for r in rows:
        by[r["stage"]] = round(by.get(r["stage"], 0) + r["cost"], 6)
    return {"usd": round(sum(r["cost"] for r in rows), 6), "calls": len(rows), "usd_by_stage": by}


def grade(task, patch):
    """Common yardstick, applied the same way to every agent. Never shown to an agent."""
    rc, out = agents.regression(task, patch)
    res = {"changed": sorted(patch), "repo_tests_pass": rc == 0}
    d = tasks.ROOT / "graders" / task.id
    if d.is_dir():
        files = {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}
        names = sorted(n for n in files if "/" not in n and n.startswith(("sec_", "fn_")) and n.endswith(".sh"))
        got = {n: v[0] for n, v in agents.run_tests(task, patch, files, names).items()}
        res.update(private_tests=got, solved=bool(names) and all(v == 0 for v in got.values()) and rc == 0)
    return res


def one(task, agent, model, cap, minutes, root, finder=None):
    out = root / agent / task.id
    out.mkdir(parents=True)
    t0 = time.time()
    r = {"task": task.id, "agent": agent, "model": model, "finder": finder, "cap_usd": cap}
    try:
        if agent == "opencode":
            patch, ev = agents.run_opencode(task, model, cap, out, minutes)
        elif agent == "guard":
            patch, ev = agents.Guard(task, Gateway(model, cap, out / "ledger.jsonl"), out, minutes).run()
        elif agent == "discover":
            from . import discover
            f = Gateway(finder, cap, out / "ledger.jsonl") if finder else None
            patch, ev = discover.Discover(task, Gateway(model, cap, out / "ledger.jsonl"), out, minutes, finder=f).run()
        else:
            patch, ev = agents.Staged(task, agent, Gateway(model, cap, out / "ledger.jsonl"), out, minutes).run()
        r.update(events=ev, minutes=round((time.time() - t0) / 60, 1))
        (out / "patch.diff").write_text(diff_text(task, patch))
        r.update(grade(task, patch))
    except Exception:
        r["error"] = traceback.format_exc()[-2000:]
    r.update(ledger_totals(out))
    (out / "result.json").write_text(json.dumps(r, indent=1))
    print(json.dumps({k: r.get(k) for k in ("agent", "task", "usd", "calls", "minutes", "events", "changed", "repo_tests_pass", "solved", "error")}), flush=True)
    return r


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["run"])
    p.add_argument("--agent", nargs="+", required=True, choices=["opencode", "discover", *agents.VARIANTS])
    p.add_argument("--tasks", nargs="+", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--finder", help="discover only: model that audits and reproduces, e.g. local/NAME for our own server")
    p.add_argument("--cap", type=float, required=True, help="USD per agent per task")
    p.add_argument("--minutes", type=int, default=60)
    p.add_argument("--jobs", type=int, default=2)
    a = p.parse_args()
    root = tasks.ROOT / "runs" / time.strftime("%Y%m%d-%H%M%S")
    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(lambda x: one(*x, a.model, a.cap, a.minutes, root, a.finder),
                    [(t, g) for t in tasks.load(a.tasks) for g in a.agent]))
    print(root)


if __name__ == "__main__":
    main()
