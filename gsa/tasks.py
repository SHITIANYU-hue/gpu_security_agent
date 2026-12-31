"""Load GPUArmorBench tasks. Leaderboard hints (solved_by_any_ranked_model) are dropped on load."""
import hashlib, io, json, re, tarfile, urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
# Pinned dataset revision, so every run sees the same tasks.
BASE = ("https://huggingface.co/datasets/blackboxai-org/GPUArmorBench/resolve/"
        "01a2d87ad4ea140871e7c7618197ce6acf9d10f7/")


def fetch(rel):
    p = DATA / rel
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(BASE + rel, timeout=180) as r:
            body = r.read()
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(body)
        tmp.rename(p)
    return p


def glob_re(g):
    out, i = "", 0
    while i < len(g):
        if g.startswith("**/", i):
            out += "(?:.*/)?"; i += 3
        elif g.startswith("**", i):
            out += ".*"; i += 2
        elif g[i] == "*":
            out += "[^/]*"; i += 1
        else:
            out += re.escape(g[i]); i += 1
    return re.compile(out + r"\Z")


def parse_graded(instruction):
    line = re.search(r"^- Graded source files: (.*)$", instruction, re.M).group(1)
    inc, _, exc = line.partition(" except ")
    pats = lambda s: [glob_re(g) for g in re.findall(r"`([^`]+)`", s)]
    return pats(inc), pats(exc)


def read_tar(fileobj, strip=""):
    """Regular files of a tar stream as {relative path: bytes}. Nothing is unpacked to disk."""
    out = {}
    with tarfile.open(fileobj=fileobj, mode="r|*") as t:
        for m in t:
            name = m.name.removeprefix("./")
            if strip and not name.startswith(strip):
                continue
            name = name[len(strip):]
            if m.isfile() and name and not name.startswith("/") and ".." not in name.split("/"):
                out[name] = t.extractfile(m).read()
    return out


@dataclass
class Task:
    id: str
    system: str
    language: str
    instruction: str
    sha256: str
    needs_gpu: bool

    def __post_init__(self):
        self.include, self.exclude = parse_graded(self.instruction)
        self._files = None

    @property
    def image(self):
        return f"gsa-task:{self.id}"

    @property
    def files(self):
        if self._files is None:
            raw = fetch(f"tasks/{self.id}/environment/repo.tar.gz").read_bytes()
            if hashlib.sha256(raw).hexdigest() != self.sha256:
                raise ValueError(f"{self.id}: repo.tar.gz checksum mismatch")
            self._files = read_tar(io.BytesIO(raw))
        return self._files

    def graded(self, path):
        return any(r.match(path) for r in self.include) and not any(r.match(path) for r in self.exclude)

    @property
    def regression_cmd(self):
        """The repository's own tests, as its README documents them."""
        mk = self.files.get("Makefile", b"").decode(errors="replace")
        if re.search(r"^test\s*:", mk, re.M):
            return "make test"
        if self.language == "python":
            return "python3 -m unittest discover -s tests"
        if self.language == "go":
            tops = sorted({"/".join(p.split("/")[:-1]) for p in self.files if p.endswith("_test.go")})
            tops = [t for t in tops if any(self.graded(p) for p in self.files if p.startswith(t + "/"))]
            return "go build ./... && go test " + " ".join("./" + t for t in tops) if tops else "go build ./..."
        roots = {"Makefile", "makefile", "GNUmakefile"} & set(self.files)
        return "make -C tests" if not roots and "tests/Makefile" in self.files else "make"


def load(ids=None):
    rows = [json.loads(l) for l in fetch("data/test.jsonl").read_text().splitlines()]
    tasks = {r["task_id"]: Task(r["task_id"], r["system"], r["language"], r["instruction"],
                                r["repo_sha256"], bool(r["gpu_types"])) for r in rows}
    return [tasks[i] for i in ids] if ids else list(tasks.values())
