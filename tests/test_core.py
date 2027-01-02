import http.client, io, json, os, tempfile, unittest, urllib.error
from pathlib import Path
from unittest import mock
from gsa import agents, discover, gateway, host, loop, tasks
from gsa.sandbox import Sandbox

T = tasks.load(["real-09"])[0]


class Core(unittest.TestCase):
    def test_globs(self):
        t = tasks.load(["real-03"])[0]
        self.assertTrue(t.graded("internal/x.go") and t.graded("internal/a/b.go"))
        self.assertFalse(t.graded("internal/a/b_test.go") or t.graded("cmd/x.go"))
        self.assertTrue(all(any(x.graded(p) for p in x.files) for x in [t, T]))

    def test_no_leaderboard_hint(self):
        self.assertNotIn("solved", " ".join(vars(T)))

    def test_sandbox_offline_and_patch(self):
        with Sandbox(T, {"vllm/version.py": None}) as sb:
            self.assertNotEqual(sb.run("python3 -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\"")[0], 0)
            self.assertEqual(sb.run("env | grep -ci openrouter")[0], 1)
            self.assertEqual(sb.run("sleep 9", 1)[0], 124)
            sb.run("echo '#x' >> vllm/sampling_params.py; echo bad >> tests/test_sampling_params_basic.py; echo n > vllm/new.py; mkdir -p vllm/__pycache__; echo c > vllm/__pycache__/a.pyc")
            p = sb.patch()
        self.assertEqual(set(p), {"vllm/sampling_params.py", "vllm/new.py", "vllm/version.py"})
        self.assertIsNone(p["vllm/version.py"])

    def test_edit_needs_unique_match(self):
        with Sandbox(T) as sb:
            sb.put("/work", {"f": b"a a b"})
            e = lambda o: loop.tool(sb, "edit", {"path": "/work/f", "old": o, "new": "$&\\1"})
            self.assertIn("2 times", e("a"))
            self.assertEqual(e("b"), "edited")
            self.assertEqual(sb.get("/work")["f"], b"a a $&\\1")

    def test_gate(self):
        with tempfile.TemporaryDirectory() as d:
            s = agents.Staged(T, "full", None, Path(d), 5)
            s.files, s.sec, s.fn = {"s.sh": b"grep -q FIXED vllm/version.py || exit 42", "f.sh": b"exit 0"}, ["s.sh"], ["f.sh"]
            src = T.files["vllm/version.py"]
            self.assertIn("No graded", s.gate({}))
            self.assertIn("s.sh: exit 42", s.gate({"vllm/version.py": src + b"\n#x\n"}))
            self.assertIsNone(s.gate({"vllm/version.py": src + b"\n# FIXED\n"}))
            self.assertIn("own tests now fail", s.gate({"vllm/version.py": src + b"\n# FIXED\n", "vllm/sampling_params.py": b"raise SystemExit(3)"}))
            s.log.close()

    def test_critic_sends_fix_back(self):
        """Scripted model: the first fix is partial, the critic proves it, the second fix is complete."""
        src = T.files["vllm/version.py"].decode()
        py = lambda w: f"grep -q {w} vllm/version.py || exit 42"
        sh = lambda n, w: ("write", {"path": f"/work/tests/{n}", "content": py(w)})
        add = lambda w: ("bash", {"command": f"echo '# {w}' >> vllm/version.py"})
        script = {
            "map": [("submit", {"paths": [{"location": "a", "input": "b", "status": "safe"}]}),
                    ("submit", {"paths": [{"location": "a", "input": "b", "status": "violates"}]})],
            "tests": [sh("s1.sh", "ONE"), ("write", {"path": "/work/tests/f.sh", "content": "exit 0"}),
                      ("submit", {"security_tests": ["f.sh"], "functional_tests": ["f.sh"]}),
                      ("submit", {"security_tests": ["s1.sh"], "functional_tests": ["f.sh"]})],
            "fix": [("submit", {"root_cause": "x"}), add("ONE"), ("submit", {"root_cause": "x"})],
            "critic1": [("submit", {"verdict": "problem", "kind": "security", "test": "f.sh", "explanation": "e"}),
                        sh("s2.sh", "TWO"),
                        ("submit", {"verdict": "problem", "kind": "functional", "test": "s2.sh", "explanation": "e"}),
                        ("submit", {"verdict": "problem", "kind": "security", "test": "s2.sh", "explanation": "e"})],
            "fix2": [("submit", {"root_cause": "x"}), add("TWO"), ("submit", {"root_cause": "x"})],
            "critic2": [("submit", {"verdict": "clean", "explanation": "e"})],
        }

        class Fake:
            spent = 0.0

            def chat(self, messages, tools, stage):
                n, a = script[stage].pop(0)
                return {"message": {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "1", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}]}}
        with tempfile.TemporaryDirectory() as d:
            s = agents.Staged(T, "full", Fake(), Path(d), 10)
            patch, ev = s.run()
        self.assertFalse(any(script.values()), script)          # every rejection and retry happened
        self.assertEqual([e[1] for e in ev], ["ok", "ok", "ok", "proved a security problem", "ok", "ok"])
        self.assertEqual(patch["vllm/version.py"].decode(), src + "# ONE\n# TWO\n")
        self.assertEqual(s.sec, ["s1.sh", "s2.sh"])

    def test_shrink_is_rare_and_deep(self):
        mk = lambda n: [{"role": "tool", "content": "x" * 10_000} for _ in range(n)]
        m = mk(60); loop.shrink(m)
        self.assertEqual(sum(x["content"][0] == "[" for x in m), 0)         # below the limit nothing changes
        m = mk(80); loop.shrink(m)
        cut = sum(x["content"][0] == "[" for x in m)
        self.assertGreater(cut, 40)
        m += mk(5); loop.shrink(m)
        self.assertEqual(sum(x["content"][0] == "[" for x in m), cut)       # and then it stays stable

    def guard(self, engine, script):
        class Fake:
            name, cap, spent = "m", 1.0, 0.0

            def chat(self, messages, tools, stage):
                n, a = script[stage].pop(0)
                return {"message": {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "1", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}]}}
        src = T.files["vllm/version.py"]

        def oc(task, model, cap, out, minutes, prompt, patch=None, files=None, stage=""):
            old = (patch or {}).get("vllm/version.py", src)
            return {"vllm/version.py": old + engine[stage]}, 0
        with tempfile.TemporaryDirectory() as d, mock.patch.object(agents, "opencode", oc):
            g = agents.Guard(T, Fake(), Path(d), 30)
            patch, ev = g.run()
        return patch["vllm/version.py"][len(src):], g.status, ev

    CRITIC = [("write", {"path": "/work/tests/s2.sh", "content": "grep -q TWO vllm/version.py || exit 42"}),
              ("submit", {"verdict": "problem", "kind": "security", "test": "s2.sh", "explanation": "e"})]

    def test_guard_revises_until_clean(self):
        got = self.guard({"fix": b"# ONE\n", "fix2": b"# TWO\n"},
                         {"critic1": list(self.CRITIC), "critic2": [("submit", {"verdict": "clean", "explanation": "e"})]})
        self.assertEqual(got[:2], (b"# ONE\n# TWO\n", "verified"), got)

    def test_guard_never_takes_a_worse_revision(self):
        got = self.guard({"fix": b"# ONE\n", "fix2": b"raise SystemExit(3)\n", "fix3": b"# no\n"}, {"critic1": list(self.CRITIC)})
        self.assertEqual(got[0], b"# ONE\n", got)
        self.assertTrue(got[1].startswith("escalate"), got)

    def test_discover_hides_the_answer(self):
        with tempfile.TemporaryDirectory() as d:
            g = mock.Mock(cap=1.0, spent=0.0)
            x = discover.Discover(T, g, Path(d), 10)
            text = x.brief() + x.task.instruction
            x.log.close()
        self.assertNotIn("token id it carries", text)
        self.assertNotIn("vllm/v1/sample/**", text)
        self.assertTrue(x.task.graded("vllm/sampling_params.py"))
        self.assertFalse(x.task.graded("tests/test_sampling_params_basic.py"))
        self.assertIn("token id it carries", T.instruction)

    def test_host_rules(self):
        f = {"disk": "/dev/vda1 1 1 0 100% /", "listen": 'LISTEN 0 1 *:1338 *:* users:(("containerd",pid=1,fd=1))\nLISTEN 0 1 127.0.0.1:11434 0.0.0.0:* users:(("ollama",pid=2,fd=1))',
             "sshd": "passwordauthentication no\npermitrootlogin yes", "ctk": "version 1.17.7", "log_5min": "9", "updates": "0", "firewall": "1"}
        t = [x["title"] for x in host.judge(f, lambda p: True)]
        self.assertEqual(len(t), 4, t)
        flood = host.judge({"log_5min": "9000", "log_top": "5 rsyslogd: No space left on device"}, lambda p: True)
        self.assertIn("free space first", flood[0]["suggested_fix"])
        self.assertIn("CVE-2025-23266", t[0])
        self.assertFalse([x for x in host.judge({**f, "ctk": "version 1.20.2"}, lambda p: True) if "CVE" in x["title"]])

    def test_last_turns_can_only_submit(self):
        seen = []

        class Lazy:
            spent = 0.0

            def chat(self, messages, tools, stage):
                seen.append([t["function"]["name"] for t in tools])
                n, a = ("submit", {"x": "1"}) if seen[-1] == ["submit"] else ("bash", {"command": "true"})
                return {"message": {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "1", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}]}}
        with tempfile.TemporaryFile("w") as log, Sandbox(T) as sb:
            r = loop.run_stage(Lazy(), sb, "s", "", "", {}, lambda a, sb: (True, a["x"]), log, 9e12, max_turns=8)
        self.assertEqual((r, len(seen)), ("1", 5))

    def test_rushed_review_is_not_verified(self):
        got = self.guard({"fix": b"# ONE\n"}, {"critic1": [("bash", {"command": "true"})] * 76 + [("submit", {"verdict": "clean", "explanation": "e"})]})
        self.assertEqual(got[1], "tests pass, review unfinished", got)

    def test_local_model_is_free_and_fits_its_window(self):
        with tempfile.TemporaryDirectory() as d:
            g = gateway.Gateway("local/x", 0.0, Path(d) / "l")
        self.assertEqual((g.model, g.pin, g.pout, g.key), ("x", 0.0, 0.0, "unused"))
        m = [{"role": "tool", "content": "x" * 40_000} for _ in range(6)]
        loop.shrink(m, *g.window)
        self.assertLessEqual(sum(len(x["content"]) for x in m), g.window[0])
        self.assertEqual([x["content"][0] for x in m[-2:]], ["x", "x"])

    def test_finder_reproduces_but_does_not_judge(self):
        main, find, seen = mock.Mock(cap=1.0, spent=0.0), mock.Mock(), {}
        with tempfile.TemporaryDirectory() as d:
            x = discover.Discover(T, main, Path(d), 10, finder=find)
            with mock.patch.object(agents.Guard, "stage", lambda self, name, *a, **k: seen.setdefault(name, self.gw)):
                for n in ("audit", "repro1", "critic1"):
                    x.stage(n)
            x.log.close()
        self.assertEqual(seen, {"audit": main, "repro1": find, "critic1": main})
        self.assertIs(x.gw, main)

    def test_reproduction_says_what_is_missing_and_falls_back(self):
        main, find, seen = mock.Mock(cap=1.0, spent=0.0), mock.Mock(), []
        with tempfile.TemporaryDirectory() as d:
            x = discover.Discover(T, main, Path(d), 10, finder=find)
            sb = mock.Mock()
            sb.get.return_value = {"sec_a.sh": b"", "fn_a.sh": b"", "__pycache__/h.pyc": b""}

            def stage(self, name, prompt, schema, accept, **k):
                seen.append((name, self.gw))
                if self.gw is find:
                    ok, why = accept({"verdict": "confirmed", "explanation": "x"}, sb)
                    seen.append((ok, why))
                    raise loop.StageFailed("4 submissions rejected")
                return None
            f = {"title": "t", "location": "a.py:1", "impact": "i", "confidence": 9}
            with mock.patch.object(agents.Guard, "stage", stage), mock.patch.object(x, "audit", lambda: [f]), \
                    mock.patch.object(discover, "scan", lambda files: {"ran": True, "findings": []}):
                x.run()
            rep = (Path(d) / "report.md").read_text()
        self.assertEqual(seen[0], ("repro1", find))
        self.assertFalse(seen[1][0])
        self.assertIn("left out security_tests and functional_tests", seen[1][1])
        self.assertIn("['fn_a.sh', 'sec_a.sh']", seen[1][1])
        self.assertEqual(seen[2], ("repro1-main", main))
        self.assertIn("did not reproduce", rep)

    def test_a_dead_finder_does_not_stop_the_run(self):
        main, find = mock.Mock(cap=1.0, spent=0.0), mock.Mock()
        with tempfile.TemporaryDirectory() as d:
            x = discover.Discover(T, main, Path(d), 10, finder=find)
            with mock.patch.object(agents.Guard, "stage", side_effect=RuntimeError("connection refused")):
                self.assertRaises(loop.StageFailed, x.stage, "repro1")
                self.assertRaises(RuntimeError, x.stage, "audit")
            self.assertIs(x.gw, main)
            x.log.close()

    def test_later_repair_cannot_undo_an_earlier_one(self):
        one = ({"s.sh": b"grep -q good a.py || exit 42"}, ["s.sh"])
        with tempfile.TemporaryDirectory() as d:
            g = discover.Repair(T, mock.Mock(cap=1.0, spent=0.0), Path(d), 10)
            g.base_ok, g.earlier = False, [one]
            g.files, g.sec, g.fn = {"s.sh": b"grep -q good b.py || exit 42"}, ["s.sh"], []
            self.assertIn("undoes an earlier repair", g.gate({"b.py": b"good\n"}))
            self.assertIsNone(g.gate({"a.py": b"good\n", "b.py": b"good\n"}))
            made = {"vllm/version.py": b"y", "px.png": b"x", "new.py": b"y"}
            with mock.patch.object(agents.Guard, "engine", lambda self, *a, **k: made):
                self.assertEqual(set(g.engine("fix")), {"vllm/version.py", "new.py"})
            g.log.close()

    def test_sweep_reads_every_line(self):
        files = {"a.py": b"x = 1\n" * 20_000, "b.py": b"y = 2\n" * 50, "c.py": b"z" * 100_000}
        p = discover.pieces(files)
        self.assertLess(max(map(len, p)), 55_000)
        got = "".join(p)
        self.assertTrue(all(f"\n{i} x = 1" in got for i in range(1, 20_001)))
        self.assertIn("=== b.py\n1 y = 2", got)
        self.assertIn("=== c.py", got)

    def test_regression_command_without_a_root_makefile(self):
        t = tasks.Task("x", "x", "cpp", "- Graded source files: `src/**`", "", False)
        t._files = {"tests/Makefile": b"all:\n\ttrue\n"}
        self.assertEqual(t.regression_cmd, "make -C tests")
        t._files["Makefile"] = b"all:\n"
        self.assertEqual(t.regression_cmd, "make")

    def test_places_named_in_more_passes_come_first(self):
        n = lambda loc, p, c=50: {"location": loc, "title": "t", "confidence": c, "pass": p}
        got = discover.merge([n("a/x.go:300", 1, 90), n("x.go:10-20", 1), n("a/x.go:12", 2), n("a/x.go line 14", 2), n("somewhere", 3, "high")])
        self.assertEqual([(g["votes"], g["location"]) for g in got][:2], [(2, "x.go:10-20"), (1, "a/x.go:300")])
        self.assertEqual(len(got), 3)

    def test_broken_replies_and_busy_credit_are_retried(self):
        with tempfile.TemporaryDirectory() as d:
            g = gateway.Gateway("local/m", 1, Path(d) / "l")
            ok = io.BytesIO(b'{"choices": [{"message": {}}], "usage": {}}')
            busy = lambda text: urllib.error.HTTPError("u", 402, "x", {}, io.BytesIO(text))
            with mock.patch.object(gateway.time, "sleep"), mock.patch("urllib.request.urlopen") as u:
                u.side_effect = [http.client.IncompleteRead(b"x"), busy(b"in_flight_budget_exhausted"), ok]
                self.assertEqual(g.chat([], [], "x"), {"message": {}})
                u.side_effect = [busy(b"Insufficient credits"), ok]
                self.assertRaises(RuntimeError, g.chat, [], [], "x")

    def test_budget(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(gateway, "load_key", lambda: "k"):
            g = gateway.Gateway("qwen/qwen4-35b-a3b", 0.02, Path(d) / "l")
            g.pin, g.pout = 1e-7, 5e-7          # live prices change
            sent = []

            def fake(req, timeout):
                sent.append(json.loads(req.data))
                raise urllib.error.URLError("down")
            with mock.patch("urllib.request.urlopen", fake):
                body = {"messages": [], "model": "other", "plugins": [{"id": "web"}], "tools": [{"type": "openrouter:web_search"}]}
                with self.assertRaises(urllib.error.URLError):
                    g.open(body, "x")
                self.assertGreater(g.spent, 0)          # unknown outcome is charged, not free
                self.assertEqual(g.held, 0)
                with self.assertRaises(gateway.BudgetExceeded):
                    g.open(body, "x")
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0]["model"], "qwen/qwen4-35b-a3b")
            self.assertFalse({"plugins", "tools"} & set(sent[0]))

    def test_second_provider(self):
        listing = {"data": [{"id": "google/gemini-x", "pricing": {"prompt": "1e-6", "completion": "1e-5", "input_cache_read": "1e-7"}}]}
        reply = {"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 1000, "completion_tokens": 100}}
        sent = []

        def fake(req, timeout):
            if isinstance(req, str):
                return io.BytesIO(json.dumps(listing).encode())
            sent.append((req.full_url, req.headers["Authorization"], json.loads(req.data)))
            return io.BytesIO(json.dumps(reply).encode())
        env = {"GSA_ALT_API": "https://alt.example/v1", "GSA_ALT_KEY": "k2"}
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env), mock.patch("urllib.request.urlopen", fake):
            g = gateway.Gateway("alt/gemini-x", 5, Path(d) / "l")
            g.chat([], None, "x")
            first = g.spent
            reply["usage"]["prompt_tokens_details"] = {"cached_tokens": 900}
            g.chat([], None, "x")
        self.assertEqual(sent[0][0], "https://alt.example/v1/chat/completions")
        self.assertEqual(sent[0][1], "Bearer k2")
        self.assertEqual(sent[0][2]["model"], "gemini-x")
        self.assertEqual(g.name, "alt/gemini-x")        # what the repair stage passes on to the proxy
        self.assertAlmostEqual(first, 0.002)
        self.assertAlmostEqual(g.spent - first, 0.00119)        # cached tokens at the cached price

    def test_second_provider_gets_its_reasoning_back(self):
        chunk = {"choices": [{"delta": {"reasoning_content": "think"}}]}
        d = gateway.reasoning_in(chunk)["choices"][0]["delta"]
        self.assertEqual((d["reasoning"], d["reasoning_details"][0]["text"]), ("think", "think"))
        self.assertEqual(d["reasoning_details"][0]["format"], "unknown")        # OpenCode drops it otherwise
        self.assertNotIn("reasoning_content", d)
        sent = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "", "reasoning": "x",
                 "reasoning_details": [{"type": "reasoning.text", "text": "thi"}, {"type": "reasoning.text", "text": "nk"}]}]
        got = gateway.reasoning_out(sent)
        self.assertEqual(got[1], {"role": "assistant", "content": "", "reasoning_content": "think"})
        self.assertEqual(got[0], sent[0])
        self.assertIn("reasoning_details", sent[1])     # the caller's history is left alone
        self.assertEqual(gateway.reasoning_out([{"role": "assistant", "reasoning": "x"}])[0]["reasoning_content"], "x")

    def test_reservation_follows_real_cost(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(gateway, "load_key", lambda: "k"):
            g = gateway.Gateway("qwen/qwen4-35b-a3b", 1.0, Path(d) / "l")
            g.pin, g.pout = 1e-6, 1e-5          # worst case per call: 0.32 for the output alone
            reply = json.dumps({"choices": [{"message": {}}], "usage": {"prompt_tokens": 9, "completion_tokens": 1, "cost": 0.05}})
            n = 0
            with mock.patch("urllib.request.urlopen", lambda req, timeout: io.BytesIO(reply.encode())):
                with self.assertRaises(gateway.BudgetExceeded):
                    while n < 100:
                        g.chat([], None, "x")
                        n += 1
            self.assertEqual(n, 17)             # 0.85 spent; the worst-case rule would have stopped at 0.70
            self.assertLessEqual(g.spent, g.cap)

    def test_void_runs_are_repeated_and_capped_runs_count(self):
        from gsa import batch
        ok, refused = json.dumps({"cost": 1, "usage": {}}), json.dumps({"cost": 0, "usage": {}, "http": 403})
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            self.assertFalse(batch.finished(d))
            (d / "result.json").write_text("{}")
            (d / "fix").mkdir()
            (d / "fix/ledger.jsonl").write_text(refused + "\n" + ok + "\n")
            self.assertTrue(batch.finished(d))          # a refusal that passed does no harm
            (d / "fix/ledger.jsonl").write_text(ok + "\n" + refused + "\n")
            self.assertFalse(batch.finished(d))
            (d / "fix/ledger.jsonl").write_text(ok + "\n")
            (d / "result.json").write_text('{"events": [["stopped", "BudgetExceeded: spent"]]}')
            self.assertTrue(batch.finished(d))          # ended at its own cap: a result
            (d / "result.json").write_text('{"events": [["stopped", "RuntimeError: proxy did not start"]]}')
            self.assertFalse(batch.finished(d))
            (d / "result.json").write_text('{"error": "crash"}')
            self.assertFalse(batch.finished(d))

    def test_grading_counts_and_patch_round_trip(self):
        from gsa import grading
        from gsa.sandbox import diff_text
        t = mock.Mock(id="t", files={"a.py": b"x = 1\n", "b.py": b"y = 1\n"})
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "patch.diff"
            f.write_text(diff_text(t, {"a.py": b"x = 2\n", "new/c.py": b"z = 3\n"}))
            self.assertEqual(grading.load_patch(t, f), {"a.py": b"x = 2\n", "new/c.py": b"z = 3\n"})
            f.write_text("")
            self.assertEqual(grading.load_patch(t, f), {})
        files = {n: b"" for n in ("sec_a.sh", "fn_b.sh", "extra_c.sh", "helper.py")}
        run = lambda t, p, f, names: {n: (42 if n == "extra_c.sh" else 0, "") for n in names}
        with mock.patch.object(grading, "read_dir", lambda d: files), mock.patch.object(agents, "run_tests", run), \
                mock.patch.object(agents, "regression", lambda t, p: (0, "")):
            r = grading.grade(t, {"a.py": b""}, extra=True)
        self.assertTrue(r["solved"])                    # extra tests are reported, not counted
        self.assertEqual(r["private_tests"]["extra_c.sh"], 42)


if __name__ == "__main__":
    unittest.main()
