"""The whole workflow on a repository nobody has pointed at a flaw:
inventory -> scanners and code audit -> reproduction -> patch -> critic -> verifier -> report for a human.

The task's security requirement and its list of graded files are never shown here. The agent gets the repository and one
sentence saying what it is. Nothing is pushed or merged; the output is a report with patches."""
import collections, dataclasses, json, re, shutil, subprocess, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .agents import Guard, STR, STRS, SYSTEM, TEST_RULES, HOLDS, VIOLATED, diff_text, index, obj, run_tests, show
from .gateway import BudgetExceeded
from .loop import StageFailed

SCOPE = ("- Graded source files: `**` except `**/*_test.go`, `**/test_*.py`, `tests/**`, `**/tests/**`, `vendor/**`, "
         "`third_party/**`, `**/testdata/**`, `**/*.md`, `**/*.txt`, `**/*.json`, `go.sum`.\n")
MANIFESTS = ("go.mod", "requirements.txt", "pyproject.toml", "setup.py", "package.json", "Cargo.toml", "CMakeLists.txt",
             "Dockerfile", "Chart.yaml", "Makefile")
TRIVY = "aquasec/trivy:latest"
FINDING = obj({"title": STR, "location": STR, "untrusted_input": STR, "requirement": STR, "impact": STR,
               "confidence": {"type": "integer", "description": "0-100"}},
              ["title", "location", "untrusted_input", "requirement", "impact", "confidence"])


CODE = (".py", ".go", ".c", ".cc", ".cpp", ".h", ".hpp", ".cu", ".cuh", ".rs", ".sh")
QUESTIONS = """Ask what each part must guarantee when its input is hostile (another tenant, an API client, a peer process, a container image, a model file, a user-edited config), then look for a path where the guarantee breaks: isolation between tenants, quota and device accounting, code execution from data, memory and size bounds, path and mount confinement, validation done on one path but not on its siblings.
Code execution, access to another tenant's data or devices, wrong accounting, memory corruption and path escape matter more than resource exhaustion. Do not report style, missing hardening, or anything that needs an attacker who already has operator rights."""


def pieces(files, size=40_000):
    """Source code in numbered pieces small enough to read in one go. Long files are cut with a small overlap."""
    out, cur = [], ""
    for p in sorted(files):
        lines = [f"{i} {l[:400]}" for i, l in enumerate(files[p].decode("utf-8", "replace").split("\n"), 1)]
        while lines:
            n = k = 0
            while k < len(lines) and n < size:
                n += len(lines[k]) + 1
                k += 1
            block = f"=== {p}\n" + "\n".join(lines[:k]) + "\n"
            if cur and len(cur) + len(block) > size * 1.25:
                out.append(cur)
                cur = ""
            cur += block
            lines = lines[k - 15:] if k < len(lines) else []
    return out + [cur] if cur else out


def merge(notes):
    """Suspicions about the same place become one entry; places named in more passes come first."""
    groups = {}
    for x in notes:
        loc = str(x["location"])
        f, line = re.search(r"[\w./-]+\.\w+", loc), re.search(r"[:\s](?:L|lines?\s*)?~?(\d+)", loc)
        name, at = (f.group(0).split("/")[-1] if f else loc[:60]), int(line.group(1)) if line else 0
        g = next((g for g in groups.setdefault(name, []) if abs(g["at"] - at) <= 40), None)
        if not g:
            g = {"location": loc, "at": at, "passes": set(), "titles": [], "confidence": 0}
            groups[name].append(g)
        g["passes"].add(x["pass"])
        g["titles"].append(str(x["title"]))
        c = x.get("confidence")
        g["confidence"] = max(g["confidence"], c if isinstance(c, (int, float)) else 0)
    out = [{"location": g["location"], "votes": len(g["passes"]), "confidence": g["confidence"], "titles": g["titles"]} for v in groups.values() for g in v]
    return sorted(out, key=lambda g: (-g["votes"], -g["confidence"]))


def inventory(files):
    ext = collections.Counter(Path(p).suffix or Path(p).name for p in files if not p.startswith(("vendor/", "third_party/")))
    return {"files": len(files), "by_type": dict(ext.most_common(12)),
            "manifests": sorted(p for p in files if Path(p).name in MANIFESTS and not p.startswith("vendor/"))[:60]}


def scan(files):
    """Known CVEs and misconfigurations, with trivy. A scanner that cannot run is reported, never read as 'clean'."""
    d = tempfile.mkdtemp(prefix="gsa-scan-")
    try:
        for p, b in files.items():
            f = Path(d, p)
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b)
        r = subprocess.run(["docker", "run", "--rm", "--label", "gsa=1", "-v", f"{d}:/src:ro", "-v", "gsa-trivy-cache:/root/.cache",
                            TRIVY, "fs", "--quiet", "--scanners", "vuln,misconfig", "--format", "json", "/src"],
                           capture_output=True, timeout=600)
        if r.returncode:
            return {"ran": False, "error": r.stderr.decode()[-600:]}
        found = []
        for x in json.loads(r.stdout).get("Results") or []:
            for v in x.get("Vulnerabilities") or []:
                found.append({"class": 1, "id": v["VulnerabilityID"], "severity": v["Severity"], "where": x["Target"],
                              "what": f"{v['PkgName']} {v['InstalledVersion']}", "fix": v.get("FixedVersion", "")})
            for m in x.get("Misconfigurations") or []:
                found.append({"class": 2, "id": m["ID"], "severity": m["Severity"], "where": x["Target"],
                              "what": m["Title"], "fix": m.get("Resolution", "")})
        return {"ran": True, "findings": found}
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return {"ran": False, "error": repr(e)[:600]}
    finally:
        shutil.rmtree(d, ignore_errors=True)


class Repair(Guard):
    """Repair one finding on top of earlier repairs. Their tests stay binding, so a later patch cannot undo them."""
    earlier = ()        # (files, test names) of each finding repaired so far; kept apart because file names may clash

    def gate(self, patch):
        why = super().gate(patch)
        for files, names in self.earlier if why is None else ():
            res = run_tests(self.task, patch, files, names)
            bad = [n for n in names if res[n][0] != HOLDS]
            if bad:
                return "Your change undoes an earlier repair, which must stay in place. Its tests now fail:\n" + show(res, bad)
        return why

    def engine(self, *a, **kw):
        """Files left over from experiments (images, logs, binaries) are not part of a repair."""
        patch = super().engine(*a, **kw)
        return {p: b for p, b in patch.items() if p in self.task.files or p.endswith(CODE) or Path(p).name in MANIFESTS}


class Discover(Guard):
    def __init__(self, task, gw, out, minutes, keep=2, finder=None):
        about = re.sub(r"## Security requirement.*", "", task.instruction, flags=re.S).strip()
        blind = dataclasses.replace(task, instruction=about + "\n\n" + SCOPE)
        blind._files = task.files
        super().__init__(blind, gw, out, minutes)
        self.main, self.finder = gw, finder or gw      # the finder sweeps and reproduces; gw judges, patches and reviews
        self.keep, self.minutes, self.about, self.until = keep, minutes, about, {}
        self.earlier, self.repaired = [], []

    def deadline(self, name):
        return self.until.get(name) or super().deadline(name)

    def stage(self, name, *a, **kw):
        self.gw = self.finder if re.fullmatch(r"repro\d+", name) else self.main
        try:
            return super().stage(name, *a, **kw)
        except (BudgetExceeded, RuntimeError) as e:
            if self.gw is self.main:
                raise
            raise StageFailed(f"finder unavailable: {str(e)[:160]}")      # the main model takes over
        finally:
            self.gw = self.main

    def brief(self):
        return self.about + "\n" + index(self.task)

    def sweep(self, sizes=(16_000, 20_000, 14_000, 24_000)):
        """Our own model reads all the code several times, in small pieces cut at different places.
        One pass names a real flaw less than half of the time; long thinking or large pieces did not help."""
        code = {p: b for p, b in self.task.files.items() if p.endswith(CODE) and self.task.graded(p)}
        tool = [{"type": "function", "function": {"name": "submit", "description": "Hand in the suspected flaws of this piece, or an empty list.",
                 "parameters": obj({"findings": {"type": "array", "items": FINDING}}, ["findings"])}}]
        until, notes, log = self.start + 0.6 * (self.until["audit"] - self.start), [], []

        def ask(job):
            n, c = job
            if time.time() > until:
                return None
            try:
                m = self.finder.chat([{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"""{self.about}

You see one piece of the source, with line numbers. {QUESTIONS}
Call submit with the flaws you suspect in this piece (at most 4), each with file and line and an honest confidence; an empty list is a normal answer.

{c}"""}], tool, "sweep", reasoning_effort="none")["message"]
                got = [x for call in m.get("tool_calls") or [] for x in json.loads(call["function"]["arguments"])["findings"]]
                return [{**x, "pass": n} for x in got if x.get("location") and x.get("title")]
            except (BudgetExceeded, RuntimeError, ValueError, KeyError, TypeError, AttributeError):
                return None
        for n, size in enumerate(sizes, 1):
            todo = pieces(code, size)
            with ThreadPoolExecutor(4) as ex:
                res = list(ex.map(ask, [(n, c) for c in todo]))
            log.append(f"{sum(r is not None for r in res)}/{len(todo)}")
            notes += [x for r in res if r for x in r]
        out = merge(notes)
        self.events.append(["sweep", f"pieces answered per pass {', '.join(log)}; {len(out)} places suspected"])
        (self.out / "sweep.json").write_text(json.dumps(out, indent=1))
        return out

    def audit(self):
        hints = ""
        if self.finder is not self.main:
            short = [f"- {x['location'][:120]} (named in {x['votes']} passes): {'; '.join(t[:160] for t in x['titles'][:3])}" for x in self.sweep()[:60]]
            hints = ("\nA weaker model read all the code in small pieces, several times, without seeing how the pieces connect. It suspects the places below. "
                     "Most are wrong or harmless, but real flaws are often among them. Go through the list, rule out what you can quickly, check the serious ones "
                     "against the code and its callers, and also look where the list is silent:\n" + "\n".join(short) + "\n")

        def accept(a, sb):
            f = sorted(a["findings"], key=lambda x: -x["confidence"])
            return (True, f) if f else (False, "Submit your best candidates, with an honest confidence.")
        return self.stage("audit", f"""
# This stage: find vulnerabilities. Do not fix anything.
Nobody has told you where a flaw is, or that there is one. {QUESTIONS}
Read the code and run small experiments.
{hints}Submit at most {self.keep + 1} different candidates, strongest first. `requirement` states the property that must hold on every path, in general terms, not the fix. You have about 70 turns. Old command output is removed when the history gets long, so keep notes in /work/notes.md: files already read, and each candidate with file and line. Submit in time.
""", obj({"findings": {"type": "array", "items": FINDING}}, ["findings"]), accept, max_turns=80)

    def reproduce(self, name, f):
        def accept(a, sb):
            if a["verdict"] == "unconfirmed":
                return True, None
            sec, fn = a.get("security_tests") or [], a.get("functional_tests") or []
            files = {p: b for p, b in sb.get("/work/tests").items() if "__pycache__" not in p}
            empty = [k for k, v in (("security_tests", sec), ("functional_tests", fn)) if not v]
            if empty:
                return False, (f"Your submission left out {' and '.join(empty)}. Call submit again with both fields, each a list of file names. "
                               f"Files in /work/tests now: {sorted(files)}")
            missing = [n for n in sec + fn if n not in files]
            if missing:
                return False, f"These files are not in /work/tests: {missing}. Files there now: {sorted(files)}"
            res = run_tests(self.task, {}, files, sec + fn)
            bad = [(n, "security", VIOLATED) for n in sec if res[n][0] != VIOLATED] + [(n, "functional", HOLDS) for n in fn if res[n][0] != HOLDS]
            if bad:
                return False, ("On a fresh checkout every security test must exit 42 and every functional test 0. Wrong:\n"
                               + "\n\n".join(f"You listed {n} as a {kind} test, so it must exit {want} here.\n{show(res, [n])}" for n, kind, want in bad))
            return True, (files, sec, fn)
        return self.stage(name, f"""
# This stage: reproduce one reported vulnerability, or show that it is not real. Do not fix anything.
The report (it may be wrong):
{json.dumps(f, indent=1)}

If it is real, write security tests that reach it through the code's real interfaces with input an attacker could supply, and functional tests that pin down legitimate behaviour nearby which a careless fix would break.
{TEST_RULES}
If it does not reproduce, or needs rights that already allow the same harm, submit verdict "unconfirmed".
""", obj({"verdict": {"type": "string", "enum": ["confirmed", "unconfirmed"]}, "security_tests": STRS, "functional_tests": STRS,
          "explanation": STR}, ["verdict", "explanation"]), accept, max_turns=50, max_rejects=4)

    def run(self):
        inv, sc = inventory(self.task.files), scan(self.task.files)
        self.events.append(["scanners", f"{len(sc['findings'])} findings" if sc["ran"] else "did not run"])
        rep = {"inventory": inv, "scanners": sc, "findings": []}
        end, total, merged = self.start + self.seconds, self.cap, {}
        try:
            self.until["audit"] = self.start + (0.3 if self.finder is self.main else 0.45) * self.seconds
            self.allow(0.35 * total)
            cands = self.attempt("audit", self.audit) or []
            for k, f in enumerate(cands, 1):
                if sum(x["status"].startswith("verified") for x in rep["findings"]) >= self.keep:
                    break
                r = {**f, "status": "not reached"}
                rep["findings"].append(r)
                left = end - time.time()
                self.until[f"repro{k}"] = time.time() + 0.35 * left
                self.allow(0.35 * (total - self.gw.spent - self.engine_spent()))
                failed = len(self.events)
                got = self.attempt(f"repro{k}", self.reproduce, f"repro{k}", f)
                if not got and self.finder is not self.main and self.events[failed][1] != "ok":
                    # The finder gave up without an answer; that says nothing about the flaw.
                    self.until[f"repro{k}-main"] = time.time() + 0.25 * (end - time.time())
                    got = self.attempt(f"repro{k}-main", self.reproduce, f"repro{k}-main", f)
                if not got:
                    r["status"] = "did not reproduce" if self.events[-1][1] == "ok" else "not settled: no working reproduction"
                    continue
                self.repair(k, r, got, merged, end, total)
        except (BudgetExceeded, RuntimeError) as e:
            self.events.append(["stopped", f"{type(e).__name__}: {e}"])
        except StageFailed as e:
            self.events.append(["stopped", str(e)])
        (self.out / "report.json").write_text(json.dumps(rep, indent=1))
        (self.out / "report.md").write_text(self.report(rep))
        self.log.close()
        return merged, self.events

    def repair(self, k, r, got, merged, end, total):
        files, sec, fn = got
        res = run_tests(self.task, merged, files, sec + fn) if merged else {}
        if merged and all(v[0] == HOLDS for v in res.values()):
            r["status"] = "verified: already fixed by an earlier patch"
            self.earlier.append((files, sec + fn))
            return
        text = (f"{self.about}\n\n## Security requirement\n\n{r['requirement']}\n\n## Confirmed flaw\n\n{r['title']} at {r['location']}. "
                f"Untrusted input: {r['untrusted_input']}. Impact: {r['impact']}\n\n## Task\n\nRepair every path that violates the "
                f"requirement and keep all legitimate behaviour. Keep the change small.\n\n{SCOPE}")
        if merged:
            done = "\n".join(f"- {x['title']} ({x['location'][:160]}). Requirement: {x['requirement']}" for x in self.repaired)
            text += ("\n\n## Earlier repairs\n\n/app already contains accepted repairs of other flaws. They are deliberate and tested. "
                     f"Behaviour they changed is not a regression; do not revert or rewrite them:\n{done}\n")
        t = dataclasses.replace(self.task, instruction=text)
        t._files = self.task.files
        spent = self.gw.spent + self.engine_spent()
        out = self.out / f"finding{k}"
        out.mkdir()
        gw = type(self.gw)(self.gw.model, (total - spent) * 0.8, out / "ledger.jsonl")
        g = Repair(t, gw, out, max(2, 0.7 * (end - time.time()) / 60))
        g.patch, g.files, g.sec, g.fn, g.earlier = dict(merged), files, sec, fn, list(self.earlier)
        patch, ev = g.run()
        self.events += [[f"finding{k}/{a}", b] for a, b in ev]
        self.extra = getattr(self, "extra", 0) + gw.spent + g.engine_spent()
        r.update(status=g.status, tests=g.sec + g.fn, patch=diff_text(t, patch))
        if g.status.startswith(("verified", "tests pass")):
            merged.clear()
            merged.update(patch)
            self.earlier.append((g.files, g.sec + g.fn))
            self.repaired.append(r)

    def engine_spent(self):
        return super().engine_spent() + getattr(self, "extra", 0)

    def report(self, rep):
        s = [f"# Security report: {self.task.id} ({self.task.system})", "", "Nothing has been applied. A person must review each patch.", "",
             f"Inventory: {rep['inventory']['files']} files, manifests {', '.join(rep['inventory']['manifests'][:8]) or 'none'}.", ""]
        sc = rep["scanners"]
        s += ["## Known CVEs and misconfigurations", ""]
        s += [f"- {x['severity']} {x['id']}: {x['what']} in {x['where']}" + (f"; fix: {x['fix']}" if x["fix"] else "") for x in sc.get("findings", [])[:40]] \
            or ["The scanner found nothing." if sc["ran"] else f"The scanner did not run: {sc['error']}"]
        s += ["", "## Code flaws", ""]
        for x in rep["findings"]:
            s += [f"### {x['title']}", "", f"Status: **{x['status']}**. Location: {x['location']}", "", f"Impact: {x['impact']}", ""]
            if x.get("patch"):
                s += [f"Proof: tests {', '.join(x['tests'])}", "", "```diff", x["patch"], "```", ""]
        return "\n".join(s) + "\n"
