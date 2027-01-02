"""Runs in its own container so opencode can reach the model, and only the model, from an offline sandbox."""
import json, os, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from gsa.gateway import BudgetExceeded, Gateway, reasoning_in

GW = Gateway(os.environ["GSA_MODEL"], float(os.environ["GSA_CAP"]), "/ledger/ledger.jsonl")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def fail(self, code, msg):
        b = json.dumps({"error": {"message": msg, "code": code}}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        if not self.path.endswith("/chat/completions"):
            return self.fail(404, "only chat completions are available")
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            r, settle = GW.open(body, os.environ.get("GSA_STAGE", "opencode"))
        except BudgetExceeded as e:
            return self.fail(402, f"budget exhausted: {e}")
        except urllib.error.HTTPError as e:
            msg = e.read()[:2000].decode("utf-8", "replace")
            # opencode gives up on 402 but retries 429; this kind of 402 passes once other requests settle.
            return self.fail(429 if e.code == 402 and "in_flight_budget" in msg else e.code, msg)
        except Exception as e:
            return self.fail(502, repr(e))
        usage = None
        try:
            with r:
                self.send_response(200)
                self.send_header("Content-Type", r.headers.get("Content-Type", "application/json"))
                self.end_headers()
                if body.get("stream"):
                    for line in r:
                        if line.startswith(b"data: {") and b'"usage"' in line:
                            usage = json.loads(line[6:]).get("usage") or usage
                        if GW.alt and line.startswith(b"data: {") and b'"reasoning_content"' in line:
                            line = b"data: " + json.dumps(reasoning_in(json.loads(line[6:]))).encode() + b"\n"
                        self.wfile.write(line)
                        self.wfile.flush()
                else:
                    raw = r.read()
                    usage = json.loads(raw).get("usage")
                    if GW.alt:
                        raw = json.dumps(reasoning_in(json.loads(raw))).encode()
                    self.wfile.write(raw)
        finally:
            settle(usage)


ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
