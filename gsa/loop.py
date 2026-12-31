"""One stage: a model with tools in a fresh sandbox, which ends only when its submission is accepted."""
import json, time

BASH = {"name": "bash", "description": "Run a bash command in /app inside the offline sandbox. State on disk persists; shell state does not.",
        "parameters": {"type": "object", "properties": {"command": {"type": "string"}, "timeout": {"type": "integer", "description": "seconds, default 120, max 600"}}, "required": ["command"]}}
READ = {"name": "read", "description": "Read a file with line numbers.",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}, "required": ["path"]}}
EDIT = {"name": "edit", "description": "Replace one exact, unique occurrence of old with new in a file.",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}}, "required": ["path", "old", "new"]}}
WRITE = {"name": "write", "description": "Create or overwrite a file.",
         "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}}


class StageFailed(Exception):
    pass


def tool(sb, name, a):
    path = a.get("path", "")
    if path and not path.startswith("/"):
        path = "/app/" + path
    if name == "bash":
        rc, out = sb.run(a["command"], min(max(int(a.get("timeout") or 120), 1), 600))
        return f"[exit {rc}]\n{out}"
    if name == "write":
        sb.put("/", {path.lstrip("/"): a["content"].encode()})
        return "written"
    from .sandbox import clip, docker
    r = docker("exec", sb.name, "cat", "--", path, check=False)
    if r.returncode:
        return "error: " + r.stderr.decode("utf-8", "replace")
    if name == "read":
        lines = r.stdout.decode("utf-8", "replace").split("\n")
        s = max(int(a.get("start") or 1), 1)
        e = min(int(a.get("end") or s + 399), s + 799, len(lines))
        return clip("\n".join(f"{i}\t{lines[i-1]}" for i in range(s, e + 1)).encode(), 40000) + f"\n[{len(lines)} lines in file]"
    if name == "edit":
        old = a["old"].encode()
        n = r.stdout.count(old) if old else 0
        if n != 1:
            return f"error: old text occurs {n} times, must be exactly 1"
        sb.put("/", {path.lstrip("/"): r.stdout.replace(old, a["new"].encode())})
        return "edited"
    return f"error: unknown tool {name}"


def blank(m):
    n = len(m["content"])
    if n <= 300:
        return 0
    m["content"] = "[old output removed to save context; run the command again if needed]"
    return n - len(m["content"])


def shrink(messages, limit=700_000, target=300_000):
    """When the history is long, blank old tool results in one go; the newest 12 always stay.
    Trimming a little on every turn would change the prompt prefix each time and defeat the provider's cache."""
    size = sum(len(json.dumps(m)) for m in messages)
    if size <= limit:
        return
    for m in [m for m in messages if m["role"] == "tool"][:-12]:
        if size <= target:
            return
        size -= blank(m)
    # A small window can be full with recent results alone: then only the newest two are sure to stay.
    for m in [m for m in messages if m["role"] == "tool"][-12:-2]:
        if size <= limit * 0.7:
            return
        size -= blank(m)


def run_stage(gw, sb, stage, system, prompt, submit_schema, accept, log, deadline, max_turns=80, max_rejects=3):
    """accept(args, sb) returns (ok, value or feedback). Feedback goes back to the model."""
    submit = {"name": "submit", "description": "Finish this stage. The controller checks the submission and may reject it with a reason.",
              "parameters": submit_schema}
    tools = [{"type": "function", "function": f} for f in (BASH, READ, EDIT, WRITE, submit)]
    messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    rejects, t0, closing = 0, time.time(), False
    gw.forced = False

    def note(kind, **kw):
        log.write(json.dumps({"stage": stage, "kind": kind, **kw}) + "\n")
        log.flush()

    note("prompt", system=system, text=prompt)
    for turn in range(max_turns):
        if time.time() > deadline:
            raise StageFailed("time limit")
        if turn == max_turns - 10:
            messages.append({"role": "user", "content": "10 turns left in this stage. Finish and call submit."})
        if not closing and (turn >= max_turns - 4 or time.time() > t0 + 0.9 * (deadline - t0)
                            or gw.spent > getattr(gw, "soft", float("inf"))):
            closing = gw.forced = True      # work that is never submitted is lost, so the last calls can only submit
            note("closing", turn=turn)
            messages.append({"role": "user", "content": "Time is up. Only submit is available now. Submit the best result you have from what you already found."})
        shrink(messages, *getattr(gw, "window", ()))
        choice = gw.chat(messages, tools[-1:] if closing else tools, stage)
        m = choice["message"]
        # reasoning_details must go back unchanged or some providers reject the next tool call.
        messages.append({k: m[k] for k in ("role", "content", "tool_calls", "reasoning_details") if m.get(k) is not None})
        note("assistant", text=m.get("content"), calls=[c["function"] for c in m.get("tool_calls") or []],
             finish=choice.get("finish_reason"))
        if not m.get("tool_calls"):
            messages.append({"role": "user", "content": "Continue with a tool call, or call submit when this stage is done."})
            continue
        accepted = None
        for c in m["tool_calls"]:
            name = c["function"]["name"]
            try:
                args = json.loads(c["function"]["arguments"] or "{}")
                if name == "submit":
                    ok, res = accept(args, sb)
                    note("submit", ok=ok, result=str(res)[:4000])
                    if ok:
                        accepted = (res,)
                        out = "accepted"
                    else:
                        rejects += 1
                        out = "REJECTED: " + res
                else:
                    out = tool(sb, name, args)
            except (KeyError, TypeError, ValueError, AttributeError) as e:
                out = f"error: bad arguments: {e!r}"
            note("tool", name=name, out=out[:4000])
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": out})
        if accepted:
            return accepted[0]
        if rejects >= max_rejects:
            raise StageFailed(f"{rejects} submissions rejected")
    raise StageFailed("turn limit")
