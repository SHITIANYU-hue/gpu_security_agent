"""Run agents over many tasks. Start the same command again to resume: finished runs are kept, void ones are repeated.

python3 -m gsa.batch --name full --agent guard opencode --model deepseek/deepseek-v4.1-flash --cap 3 --jobs 6

A run is void, and does not count, if our program crashed or the provider or account failed. A run that ended at its own
cost cap or time limit is a result and counts. Agents take turns on each task, so all meet the same provider conditions.
"""
import argparse, json, os, random, signal, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from . import cli, sandbox, tasks
from .gateway import API, load_key

REFUSED = (401, 402, 403, 408, 429)


def finished(d):
    f = d / "result.json"
    r = json.loads(f.read_text()) if f.exists() else {"error": "not run"}
    # RuntimeError: a model call, the proxy or a container failed. HTTP 400 is the exception: the agent's own request was bad.
    broken = [e for _, e in r.get("events", []) if "RuntimeError" in e and "HTTP 400" not in e]
    if r.get("error") or broken:
        return False
    for l in d.rglob("ledger.jsonl"):           # a stage whose last call was refused by the provider was cut off
        code = (json.loads(l.read_text().splitlines()[-1]) if l.stat().st_size else {}).get("http") or 0
        if code in REFUSED or code >= 500:
            return False
    return True


def balance():
    """USD left on the OpenRouter account or key, whichever is less."""
    def get(p):
        return json.load(urllib.request.urlopen(urllib.request.Request(f"{API}/{p}", headers={"Authorization": "Bearer " + load_key()}), timeout=30))["data"]
    c, k = get("credits"), get("key")
    left = c["total_credits"] - c["total_usage"]
    return left if k.get("limit_remaining") is None else min(left, k["limit_remaining"])


def cleanup(*_):
    """Stopped from outside: remove this process's containers and networks."""
    mine = f"label={sandbox.OWNER}"
    for kind, rm in ((["ps", "-aq"], ["rm", "-f"]), (["network", "ls", "-q"], ["network", "rm"])):
        ids = sandbox.docker(*kind, "--filter", mine, check=False).stdout.decode().split()
        if ids:
            sandbox.docker(*rm, *ids, check=False)
    os._exit(1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True, help="results go to runs/NAME")
    p.add_argument("--agent", nargs="+", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--tasks", nargs="+", help="default: all tasks of the benchmark")
    p.add_argument("--cap", type=float, required=True, help="USD per agent per task")
    p.add_argument("--minutes", type=int, default=90)
    p.add_argument("--jobs", type=int, default=2)
    p.add_argument("--seed", type=int, default=0, help="order of the tasks")
    p.add_argument("--min-balance", type=float, help="OpenRouter only: start no new run below this many USD")
    a = p.parse_args()
    root = tasks.ROOT / "runs" / a.name
    todo = tasks.load(a.tasks)
    random.Random(a.seed).shuffle(todo)
    jobs = [(t, g) for t in todo for g in a.agent]
    stop, void = threading.Event(), []
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, cleanup)

    def go(job):
        t, g = job
        d = root / g / t.id
        if finished(d) or stop.is_set():
            return
        if a.min_balance is not None and balance() < a.min_balance:
            stop.set()
            return print("STOP: balance is low", flush=True)
        if d.exists():
            (root / "void").mkdir(exist_ok=True)
            d.rename(root / "void" / f"{g}-{t.id}-{int(time.time())}")
        cli.one(t, g, a.model, a.cap, a.minutes, root)
        void.append(not finished(d))
        if void[-1]:
            print("VOID", g, t.id, flush=True)
        if len(void) >= 4 and all(void[-4:]):
            stop.set()
            print("STOP: four void runs in a row, check the provider or the account", flush=True)

    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(go, jobs))
    n = sum(finished(root / g / t.id) for t, g in jobs)
    print("FINISHED" if n == len(jobs) else "INCOMPLETE", n, "of", len(jobs), flush=True)


if __name__ == "__main__":
    main()
