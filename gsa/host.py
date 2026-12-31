"""Read-only security check of a GPU server over SSH: python3 -m gsa.host root@HOST --key FILE --out DIR
Only the fixed commands below run on the server. Fixes are printed for a person to apply, never executed."""
import argparse, json, re, socket, subprocess, time
from pathlib import Path

FACTS = {
    "disk": "df -P / | tail -1",
    "listen": "ss -Hltnp",
    "sshd": "sshd -T 2>/dev/null | grep -Ei '^(passwordauthentication|permitrootlogin|x11forwarding) '",
    "gpu": "nvidia-smi --query-gpu=name,driver_version --format=csv,noheader",
    "ctk": "nvidia-ctk --version | head -1",
    "ctk_env": "grep -hE '^[# ]*accept-nvidia-visible-devices' /etc/nvidia-container-runtime/config.toml",
    "devices": "stat -c '%a %n' /dev/nvidia* 2>/dev/null",
    "users": "getent passwd | awk -F: '$3>=1000 && $3<60000 {print $1}'",
    "firewall": "nft list ruleset 2>/dev/null | grep -c 'hook input'; ufw status 2>/dev/null | head -1",
    "log_5min": "journalctl --since '-5min' -o cat 2>/dev/null | wc -l",
    "log_top": "journalctl --since '-1min' -o cat 2>/dev/null | sed -E 's/[0-9]+/N/g' | cut -c1-200 | sort | uniq -c | sort -rn | head -3",
    "failing": "systemctl list-units --type=service --state=activating,failed --no-legend --plain | awk '{print $1, $4}'",
    "partial": "find /usr/share/ollama /root/.ollama -name '*-partial' -size +100M -printf '%k KB on disk, last written %TY-%Tm-%Td %TH:%TM, %p\\n' 2>/dev/null",
    "updates": "apt list --upgradable 2>/dev/null | grep -c -- '-security'",
    "big": "du -sh /usr/share/ollama 2>/dev/null",
}


def collect(target, key):
    script = "\n".join(f"echo '@@{k}'; ( {c} ) 2>&1" for k, c in FACTS.items())
    r = subprocess.run(["ssh", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", target, "bash -s"],
                       input=script, capture_output=True, text=True, timeout=120)
    if "@@disk" not in r.stdout:
        raise SystemExit(f"could not read {target}: {r.stderr[-500:]}")
    return {k: v.strip() for k, v in re.findall(r"^@@(\w+)\n(.*?)(?=^@@|\Z)", r.stdout, re.S | re.M)}


def version(s):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(map(int, m.groups())) if m else None


def reachable(host, port):
    try:
        with socket.create_connection((host, port), 5):
            return True
    except OSError:
        return False


def judge(f, reach):
    """facts -> findings. `reach(port)` tells whether the port answers from outside, which confirms an exposure."""
    out = []
    add = lambda sev, title, evidence, fix="", confirmed=True: out.append(
        dict(severity=sev, title=title, evidence=evidence, confirmed=confirmed, suggested_fix=fix))
    m = re.search(r"(\d+)%", f.get("disk", ""))
    if m and int(m[1]) >= 95:
        add("high", f"Root disk {m[1]}% full", " | ".join(x for x in (f["disk"], f.get("big"), f.get("partial")) if x),
            "Ask who started the unfinished model download, then remove it or move the model directory to a data disk."
            if f.get("partial") else "Find the owner of the largest directory before deleting anything.")
    for l in f.get("listen", "").splitlines():
        c = l.split()
        if len(c) < 4:
            continue
        addr, _, port = c[3].rpartition(":")
        if port == "22" or addr.startswith(("127.", "[::1]")):
            continue
        name = (re.search(r'"([^"]+)"', l) or [0, "unknown"])[1]
        up = reach(int(port))
        fix = ('In /etc/containerd/config.toml set [metrics] address = "127.0.0.1:%s", then restart containerd.' % port
               if name == "containerd" else f"Bind {name} to 127.0.0.1 or firewall port {port}.")
        add("high" if up else "low", f"{name} listens on every interface, port {port}",
            "answers from outside" if up else "listening, but not reachable from outside", fix, up)
    ssh = dict(x.lower().split(None, 1) for x in f.get("sshd", "").splitlines() if " " in x)
    if ssh.get("passwordauthentication") == "yes":
        add("high", "SSH accepts passwords", "sshd -T", "Set PasswordAuthentication no.")
    if ssh.get("permitrootlogin") == "yes":
        add("medium", "Root may log in over SSH by any enabled method", "sshd -T", "Set PermitRootLogin prohibit-password, or use named accounts.")
    v = version(f.get("ctk"))
    if v and v < (1, 17, 8):
        add("critical", "NVIDIA Container Toolkit is vulnerable to CVE-2025-23266", f["ctk"], "Upgrade to 1.17.8 or later.")
    if re.search(r"^accept-nvidia-visible-devices-envvar-when-unprivileged\s*=\s*true", f.get("ctk_env", ""), re.M):
        add("medium", "Unprivileged containers can pick GPUs through an environment variable", f["ctk_env"], "Set it to false and use volume mounts or CDI.")
    n = re.match(r"\d+", f.get("log_5min", ""))
    if n and int(n[0]) > 3000:
        add("medium", f"Log flood: {n[0]} lines in 5 minutes", re.sub(r"\s+", " ", f.get("log_top", "")), "Caused by the full disk: free space first, then restart rsyslog."
            if "No space left" in f.get("log_top", "") else "Fix the service that writes these lines, rather than muting the log.")
    if f.get("failing"):
        add("low", "Services are failing or restarting in a loop", f["failing"].replace("\n", ", "), "Configure the service, or disable it if it is not used yet.")
    n = re.match(r"\d+", f.get("updates", ""))
    if n and int(n[0]):
        add("medium", f"{n[0]} security updates are pending", "apt list --upgradable (from the server's cached list)", "Apply in a maintenance window.")
    if f.get("firewall", "").split("\n")[0].strip() == "0" and "active" not in f.get("firewall", "").replace("inactive", ""):
        add("low", "No host firewall rules", f["firewall"].replace("\n", " | "), "Allow only SSH in, or confirm the provider's firewall does.", False)
    order = ["critical", "high", "medium", "low"]
    return sorted(out, key=lambda x: order.index(x["severity"]))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("target"); p.add_argument("--key", required=True); p.add_argument("--out", required=True)
    a = p.parse_args()
    f = collect(a.target, a.key)
    found = judge(f, lambda port: reachable(a.target.split("@")[-1], port))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "host.json").write_text(json.dumps({"target": a.target, "time": time.strftime("%FT%TZ", time.gmtime()), "facts": f, "findings": found}, indent=1))
    for x in found:
        print(f"[{x['severity']}] {x['title']}\n    evidence: {x['evidence']}\n    fix (not applied): {x['suggested_fix']}")


if __name__ == "__main__":
    main()
