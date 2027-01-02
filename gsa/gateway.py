"""The only path to the model. Pins one model, reserves cost before each call, writes a ledger."""
import http.client, json, os, threading, time, urllib.error, urllib.request
from pathlib import Path

API = "https://openrouter.ai/api/v1"
MAX_OUT = 32000
LOCAL = os.environ.get("GSA_LOCAL_API", "http://127.0.0.1:11460/v1")      # the team's own model, see README


class BudgetExceeded(Exception):
    pass


def setting(name, file):
    if os.environ.get(name):
        return os.environ[name]
    for l in (Path.home() / ".config/gpu_security_agent" / file).read_text().splitlines():
        if l.startswith(name + "="):
            return l.split("=", 1)[1].strip()
    raise RuntimeError(f"{name} is not set")


def load_key():
    return setting("OPENROUTER_API_KEY", "openrouter.env")


def reasoning_out(messages):
    """OpenCode and OpenRouter keep a model's reasoning in reasoning_details; other providers read it back as reasoning_content.
    Without it the model forgets its own thinking after every tool call and thinks everything through again."""
    res = []
    for m in messages:
        m = dict(m)
        details, plain = m.pop("reasoning_details", None) or [], m.pop("reasoning", None)
        text = "".join(d.get("text") or "" for d in details) or plain
        if text and not m.get("reasoning_content"):
            m["reasoning_content"] = text
        res.append(m)
    return res


def reasoning_in(reply):
    """The same the other way round, for a whole reply or one streamed chunk."""
    for c in reply.get("choices") or []:
        for m in (c.get("delta"), c.get("message")):
            text = m.pop("reasoning_content", None) if m else None
            if text and not m.get("reasoning_details"):
                # Without a format OpenCode takes it for an unsigned Claude block and drops it from the next request.
                m.update(reasoning=text, reasoning_details=[{"type": "reasoning.text", "text": text, "format": "unknown", "index": 0}])
    return reply


class Gateway:
    def __init__(self, model, cap_usd, ledger):
        self.name = self.model = model          # name keeps the local/ or alt/ prefix; model is what the provider is sent
        self.cap, self.ledger = cap_usd, Path(ledger)
        self.lock, self.spent, self.held = threading.Lock(), 0.0, 0.0
        self.tokens = {"in": 0, "out": 0, "calls": 0}
        self.recent = []        # cost of the latest calls
        self.alt = False
        if model.startswith("local/"):      # free, never leaves our machines, but a small context window
            self.model, self.api, self.key, self.pin, self.pout = model[6:], LOCAL, "unused", 0.0, 0.0
            self.max_out, self.window = 8000, (170_000, 90_000)
            return
        self.max_out, self.window = MAX_OUT, (700_000, 300_000)
        self.alt = model.startswith("alt/")     # a second OpenAI-compatible provider; costs are counted at OpenRouter's list price
        if self.alt:
            self.model, self.api, self.key = model[4:], setting("GSA_ALT_API", "alt.env"), setting("GSA_ALT_KEY", "alt.env")
        else:
            self.api, self.key = API, load_key()
        with urllib.request.urlopen(API + "/models", timeout=60) as r:
            info = next((m for m in json.load(r)["data"] if m["id"] == model or self.alt and m["id"].split("/")[-1] == self.model), None)
        if not info:
            raise ValueError(f"unknown model {model}")
        self.pin, self.pout = float(info["pricing"]["prompt"]), float(info["pricing"]["completion"])
        self.pcache = float(info["pricing"].get("input_cache_read") or self.pin)

    def open(self, body, stage):
        """Send one request. Returns (response, settle); settle(usage) must be called once."""
        # Rebuilt from an allowlist: no plugins, web search or fallback models can be requested.
        ok = ("messages", "tools", "tool_choice", "temperature", "top_p", "stream", "reasoning", "reasoning_effort", "parallel_tool_calls")
        req = {k: body[k] for k in ok if k in body}
        req["tools"] = [t for t in req.get("tools") or [] if t.get("type") == "function"]
        if not req["tools"]:
            req.pop("tools"), req.pop("tool_choice", None)
        out = min(int(body.get("max_tokens") or body.get("max_completion_tokens") or self.max_out), self.max_out)
        req.update(model=self.model, max_tokens=out, usage={"include": True})
        if self.alt:
            req.pop("usage")
            req["messages"] = reasoning_out(req["messages"])
            if req.get("stream"):
                req["stream_options"] = {"include_usage": True}
        raw = json.dumps(req).encode()
        hold = len(raw) / 3 * self.pin + out * self.pout
        with self.lock:
            # The worst case is many times the real cost when the prompt is cached, and reserving it stopped long runs at about
            # 60% of the cap. Once three calls are known, reserve three times the dearest recent one; the cap can then be
            # overshot by part of one call.
            if len(self.recent) >= 3:
                hold = min(hold, 3 * max(self.recent))
            if self.spent + self.held + hold > self.cap:
                raise BudgetExceeded(f"spent ${self.spent:.3f} of ${self.cap:.2f}")
            self.held += hold
        t0, done = time.time(), []

        def settle(usage, http=None):
            if done:
                return
            done.append(1)
            u = usage or {}
            # No usage reported on a call that was sent: charge the reservation, never zero.
            cost = float(u["cost"]) if u.get("cost") is not None else (0.0 if usage == {} else hold)
            if self.alt and u.get("prompt_tokens") is not None:
                cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
                cost = (u["prompt_tokens"] - cached) * self.pin + cached * self.pcache + u.get("completion_tokens", 0) * self.pout
            with self.lock:
                self.held -= hold
                self.spent += cost
                if u.get("prompt_tokens") is not None:
                    self.recent = (self.recent + [cost])[-10:]
                self.tokens["in"] += u.get("prompt_tokens", 0)
                self.tokens["out"] += u.get("completion_tokens", 0)
                self.tokens["calls"] += 1
                with self.ledger.open("a") as f:
                    f.write(json.dumps({"t": t0, "sec": round(time.time() - t0, 1), "stage": stage,
                                        "cost": cost, "usage": u, **({"http": http} if http else {})}) + "\n")
        try:
            r = urllib.request.urlopen(urllib.request.Request(self.api + "/chat/completions", raw, {
                "Authorization": "Bearer " + self.key, "Content-Type": "application/json", "User-Agent": "gpu-security-agent"}), timeout=600)
        except urllib.error.HTTPError as e:
            settle({}, e.code)
            raise
        except BaseException:
            settle(None)
            raise
        return r, settle

    def chat(self, messages, tools, stage, **extra):
        err = None
        for wait in (0, 5, 20, 60, 120):
            time.sleep(wait)
            settle, d = None, None
            try:
                r, settle = self.open({"messages": messages, "tools": tools, **extra}, stage)
                with r:
                    d = json.load(r)
                if self.alt:
                    d = reasoning_in(d)
            except urllib.error.HTTPError as e:
                err = f"HTTP {e.code}: {e.read()[:800].decode('utf-8', 'replace')}"
                # A 402 of this kind passes once other requests settle; any other 402 means the account is empty.
                if e.code not in (408, 409, 429) and e.code < 500 and "in_flight_budget" not in err:
                    raise RuntimeError(err)
                continue
            except (OSError, ValueError, http.client.HTTPException) as e:        # HTTPException: the reply broke off midway
                err = repr(e)
                continue
            finally:
                if settle:
                    settle((d or {}).get("usage"))
            if d.get("choices") and not d["choices"][0].get("error"):
                return d["choices"][0]
            err = json.dumps(d)[:800]
        raise RuntimeError(f"model call failed: {err}")
