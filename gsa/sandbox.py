"""Disposable task containers. No network by default, no host mounts, no credentials."""
import io, os, subprocess, tarfile, tempfile, threading, uuid
from . import tasks as T

LABEL = "gsa=1"
OWNER = f"gsa-pid={os.getpid()}"
BUILD = threading.Lock()      # agents run in parallel on the same task


def docker(*a, **kw):
    kw.setdefault("check", True)
    return subprocess.run(["docker", *a], capture_output=True, **kw)


def build(task):
    with BUILD:
        if docker("image", "inspect", task.image, check=False).returncode == 0:
            return
        for f in ("Dockerfile", "repo.tar.gz"):
            ctx = T.fetch(f"tasks/{task.id}/environment/{f}").parent
        r = docker("build", "-q", "-t", task.image, str(ctx), check=False)
        if r.returncode:
            raise RuntimeError(f"image build failed for {task.id}: {r.stderr.decode()[-2000:]}")


def clip(b, n=12000):
    s = b.decode("utf-8", "replace")
    return s if len(s) <= n else f"{s[:n//2]}\n...[{len(s)-n} characters cut]...\n{s[-n//2:]}"


class Sandbox:
    def __init__(self, task, patch=None, tests=None, network="none", mounts=()):
        """patch: {path: bytes, or None if deleted}; tests: {name: bytes}, placed in /work/tests."""
        build(task)
        self.task, self.name = task, "gsa-" + uuid.uuid4().hex[:12]
        docker("run", "-d", "--name", self.name, "--label", LABEL, "--label", OWNER, "--network", network,
               "--cpus", "2", "--memory", "8g", "--pids-limit", "1024",
               "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", "--cap-add", "CHOWN", "--cap-add", "FOWNER",
               "--security-opt", "no-new-privileges", *[x for m in mounts for x in ("-v", m)],
               task.image, "sleep", "infinity")
        try:
            self.run("mkdir -p /work/tests")
            gone = [p for p, b in (patch or {}).items() if b is None]
            self.put("/app", {p: b for p, b in (patch or {}).items() if b is not None})
            if gone:
                docker("exec", "-w", "/app", self.name, "rm", "-f", "--", *gone)
            self.put("/work/tests", tests or {})
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        docker("rm", "-f", self.name, check=False)

    def put(self, base, files):
        if not files:
            return
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for p, b in files.items():
                i = tarfile.TarInfo(p)
                i.size, i.mode = len(b), 0o644
                t.addfile(i, io.BytesIO(b))
        docker("exec", "-i", self.name, "tar", "-xf", "-", "--no-same-owner", "-C", base, input=buf.getvalue())

    def get(self, base):
        """All regular files below an absolute directory."""
        r = docker("exec", self.name, "tar", "-C", base, "--exclude=./.git", "-cf", "-", ".", check=False)
        return T.read_tar(io.BytesIO(r.stdout)) if r.stdout else {}

    def run(self, cmd, timeout=120, env=None):
        """Run bash in /app. Returns (exit code, clipped output); 124 means timed out."""
        e = [x for k, v in (env or {}).items() for x in ("-e", f"{k}={v}")]
        with tempfile.TemporaryFile() as f:
            try:
                rc = subprocess.run(["docker", "exec", "-w", "/app", *e, self.name, "timeout", "-k", "5",
                                     str(int(timeout)), "bash", "-c", cmd], stdin=subprocess.DEVNULL,
                                    stdout=f, stderr=subprocess.STDOUT, timeout=timeout + 30).returncode
            except subprocess.TimeoutExpired:
                rc = 124
            size = f.tell()
            f.seek(0)
            data = f.read(200_000)
            if size > 400_000:
                f.seek(size - 200_000)
                data += f.read()
        return rc, clip(data)

    def patch(self):
        """Changes to graded files only. Edits anywhere else are ignored, as the official grader does."""
        now, old = self.get("/app"), self.task.files
        now = {p: b for p, b in now.items() if p in old or not p.endswith((".pyc", ".pyo", ".o"))}     # build leftovers
        if not now:
            raise RuntimeError("could not read /app back from the sandbox")
        keep = {p: b for p, b in now.items() if self.task.graded(p) and old.get(p) != b}
        keep.update({p: None for p in old if self.task.graded(p) and p not in now})
        return keep


def diff_text(task, patch):
    import difflib
    out = []
    for p in sorted(patch):
        a = task.files.get(p, b"").decode("utf-8", "replace").splitlines()
        b = (patch[p] or b"").decode("utf-8", "replace").splitlines()
        out += difflib.unified_diff(a, b, "a/" + p, "b/" + p, lineterm="", n=6)
    return "\n".join(out)
