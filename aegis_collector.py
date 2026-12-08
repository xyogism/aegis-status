#!/usr/bin/env python3
"""aegis_collector - read-only status collector shared by aegis-status and aegis-web.

Python 3 stdlib only. Never needs sudo. Every probe has a timeout and degrades
to a readable row instead of crashing. Nothing here restarts or changes anything.

Run directly:  python3 aegis_collector.py --json   (prints the snapshot as JSON)
"""
import concurrent.futures as cf
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

SCHEMA = 1
# Tailscale / Headscale hand out addresses from the carrier-grade NAT block (100.64/10)
CGNAT_NET = ipaddress.ip_network("100.%d.0.0/10" % 64)

# ----------------------------------------------------------------- config
# Optional JSON config (see config.example.json). Path: $AEGIS_STATUS_CONFIG or
# ~/.config/aegis-status/config.json. Every key is optional.
DEFAULT_CONFIG = {
    "title": "NODE STATUS",
    # [label, container name]: shown red if missing or stopped
    "containers": [],
    # port -> label: ports that may legitimately listen on the LAN / internet
    "expected_lan_ports": {},
    # extra systemd system / user units to read (name.service)
    "system_units": [],
    "user_units": [],
    # extra long-running systemd units to list under "Other services"
    "services": [],
}


def load_config():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    path = os.environ.get("AEGIS_STATUS_CONFIG") or os.path.join(
        os.path.expanduser("~"), ".config", "aegis-status", "config.json")
    try:
        with open(path) as f:
            user = json.load(f)
        if isinstance(user, dict):
            cfg.update({k: v for k, v in user.items() if k in cfg})
    except (OSError, ValueError):
        pass
    return cfg


CONFIG = load_config()
EXPECTED_CONTAINERS = [tuple(x) for x in CONFIG["containers"]]
EXPECTED_LAN_PORTS = {int(k): v for k, v in CONFIG["expected_lan_ports"].items()}
REAL_FSTYPES = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "exfat",
                "ntfs", "ntfs3", "f2fs", "jfs", "reiserfs", "nfs", "nfs4", "cifs"}

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SECRET_RE = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|auth|cookie|bearer|rpcpassword)"
    r"(\s*[=:]\s*)\S+")

RANK = {"ok": 0, "info": 0, "off": 0, "warn": 1, "bad": 2}


# ----------------------------------------------------------------- helpers
def run(cmd, timeout=4.0, env_extra=None):
    """Run a command, never raise. Returns (rc, stdout, stderr). rc 127 = missing, 124 = timeout."""
    if os.environ.get("AEGIS_LOG_CMDS"):
        sys.stderr.write("CMD %s\n" % json.dumps(cmd))
    if shutil.which(cmd[0]) is None:
        return 127, "", "%s not installed" % cmd[0]
    env = dict(os.environ, LC_ALL="C", LANG="C", SYSTEMD_COLORS="0", SYSTEMD_PAGER="")
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout, env=env, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except OSError as e:
        return 126, "", str(e)


def read(path, default=""):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def row(name, status, state, detail=""):
    return {"name": name, "status": status, "state": state, "detail": detail}


def worst(statuses):
    w = "ok"
    for s in statuses:
        if RANK.get(s, 0) > RANK[w]:
            w = s
    return w


def section(sid, title, rows, lines=None, data=None, status=None):
    sec = {"id": sid, "title": title, "rows": rows, "lines": lines or [], "data": data or {}}
    sec["status"] = status or worst(r["status"] for r in rows)
    return sec


def human_bytes(n):
    n = float(n)
    for unit in ("B", "K", "M", "G", "T", "P"):
        if abs(n) < 1024 or unit == "P":
            return ("%.0f%s" if unit in "BK" else "%.1f%s") % (n, unit)
        n /= 1024.0
    return str(n)


def human_dur(sec):
    sec = int(sec)
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m = sec // 60
    parts = []
    if d:
        parts.append("%dd" % d)
    if h or d:
        parts.append("%dh" % h)
    parts.append("%dm" % m)
    return " ".join(parts)


def redact(line, limit=160):
    line = ANSI_RE.sub("", line)
    line = SECRET_RE.sub(lambda m: m.group(1) + "=<redacted>", line)
    return line if len(line) <= limit else line[: limit - 1] + "…"


def addr_class(addr):
    """Classify a listen address string (no port)."""
    a = addr.split("%")[0].strip("[]")
    if a in ("*", "0.0.0.0", "::", ""):
        return "all"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "other"
    if ip.is_loopback:
        return "localhost"
    if ip.version == 4 and ip in CGNAT_NET:
        return "tailnet"
    if ip.version == 6 and ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return "tailnet"
    if ip.version == 4 and ip in ipaddress.ip_network("172.16.0.0/12"):
        return "docker"
    if ip.is_link_local:
        return "link-local"
    return "lan"


class TTLCache:
    """Tiny in-process cache so --watch and the web server skip slow probes."""
    def __init__(self):
        self._d = {}
        self._lock = threading.Lock()

    def get(self, key, ttl, fn):
        now = time.monotonic()
        with self._lock:
            hit = self._d.get(key)
            if hit and now - hit[0] < ttl:
                return hit[1]
        val = fn()
        with self._lock:
            self._d[key] = (time.monotonic(), val)
        return val


CACHE = TTLCache()


# ----------------------------------------------------------------- systemd
SD_PROPS = ["Id", "LoadState", "ActiveState", "SubState", "Result",
            "ActiveEnterTimestampMonotonic", "ActiveEnterTimestamp",
            "ExecMainStatus", "ExecMainExitTimestamp", "UnitFileState"]


def sd_show(units, user=False):
    """Batch `systemctl show` for many units. Returns {unit: {prop: value}}."""
    out = {u: {"LoadState": "unknown"} for u in units}
    if not units:
        return out
    cmd = ["systemctl"] + (["--user"] if user else []) + \
        ["show", "--no-pager", "-p", ",".join(SD_PROPS)] + list(units)
    rc, so, _ = run(cmd, timeout=4)
    if rc != 0 and not so:
        return out
    blocks = so.strip("\n").split("\n\n")
    for unit, blk in zip(units, blocks):
        d = {}
        for ln in blk.splitlines():
            k, _, v = ln.partition("=")
            d[k] = v
        out[unit] = d
    return out


def svc_row(label, info, proc_running=None, detail=""):
    load = info.get("LoadState", "unknown")
    act = info.get("ActiveState", "")
    sub = info.get("SubState", "")
    if act == "active":
        return row(label, "ok", "up", detail)
    if proc_running:
        return row(label, "ok", "up", ("(started by hand) " + detail).strip())
    if load in ("not-found", "unknown") or not load:
        return row(label, "bad", "missing", detail or "unit not found")
    if act == "activating":
        return row(label, "warn", "starting", sub)
    if act == "failed":
        return row(label, "bad", "FAILED", (info.get("Result", "") + " " + detail).strip())
    return row(label, "bad", "DOWN", (sub + " " + detail).strip())


_PROC_NAMES = None


def proc_names():
    """Set of process names (comm) running now. Cached per collect()."""
    global _PROC_NAMES
    if _PROC_NAMES is None:
        names = set()
        for pid in os.listdir("/proc"):
            if pid.isdigit():
                c = read("/proc/%s/comm" % pid).strip()
                if c:
                    names.add(c)
        _PROC_NAMES = names
    return _PROC_NAMES


def proc_cmdline_contains(needle):
    """True if any process command line contains needle. Never returns the cmdline."""
    for pid in os.listdir("/proc"):
        if pid.isdigit() and pid != str(os.getpid()):
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    if needle.encode() in f.read():
                        return True
            except OSError:
                pass
    return False


# ----------------------------------------------------------------- CPU / processes
def _read_cpu():
    res = {}
    for ln in read("/proc/stat").splitlines():
        if ln.startswith("cpu"):
            p = ln.split()
            vals = [int(x) for x in p[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            res[p[0]] = (sum(vals[:8]), idle)
    return res


MYPID = str(os.getpid())


def _read_procs():
    res = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        s = read("/proc/%s/stat" % pid)
        if not s:
            continue
        try:
            rp = s.rindex(")")
            name = s[s.index("(") + 1: rp]
            f = s[rp + 2:].split()
            if f[1] == MYPID:  # skip our own probes (apt, journalctl, ...)
                continue
            res[pid] = (name, int(f[11]) + int(f[12]), int(f[21]) * os.sysconf("SC_PAGE_SIZE"))
        except (ValueError, IndexError):
            pass
    return res


def sample_cpu(interval=0.5):
    c0, p0 = _read_cpu(), _read_procs()
    t0 = time.monotonic()
    time.sleep(interval)
    c1, p1 = _read_cpu(), _read_procs()
    dt = time.monotonic() - t0
    pct = {}
    for k, (tot1, idle1) in c1.items():
        if k in c0:
            dtot = tot1 - c0[k][0]
            didle = idle1 - c0[k][1]
            pct[k] = round(100.0 * (dtot - didle) / dtot, 1) if dtot > 0 else 0.0
    hz = os.sysconf("SC_CLK_TCK")
    procs = []
    for pid, (name, ticks, rss) in p1.items():
        prev = p0.get(pid)
        cpu = 100.0 * (ticks - prev[1]) / hz / dt if prev and prev[0] == name else 0.0
        procs.append({"pid": int(pid), "name": name, "cpu": round(cpu, 1), "rss": rss})
    return pct, procs


# ----------------------------------------------------------------- probes
def probe_system(cpu_pct, procs, sd_sys):
    ncpu = os.cpu_count() or 1
    rows, data = [], {}
    tot = cpu_pct.get("cpu", 0.0)
    cores = [cpu_pct[k] for k in sorted((k for k in cpu_pct if k != "cpu"), key=lambda k: int(k[3:]))]
    data["cpu_total"] = tot
    data["cores"] = cores
    mining = False
    st = "ok" if tot < 90 or mining else "warn"
    hot = sum(1 for c in cores if c >= 90)
    det = "%d cores, avg %.0f%%, max %.0f%%, %d at ≥90%%" % (
        len(cores), sum(cores) / len(cores) if cores else 0, max(cores) if cores else 0, hot)
    rows.append(row("CPU", st, "%.0f%%" % tot, det))

    la = read("/proc/loadavg").split()
    if la:
        l1 = float(la[0])
        st = "ok" if l1 <= ncpu or mining else ("warn" if l1 <= 2 * ncpu else "bad")
        rows.append(row("Load", st, la[0], "1/5/15 min: %s %s %s  (%d CPUs)" % (la[0], la[1], la[2], ncpu)))
        data["load"] = [float(x) for x in la[:3]]

    mi = {}
    for ln in read("/proc/meminfo").splitlines():
        k, _, v = ln.partition(":")
        try:
            mi[k] = int(v.split()[0]) * 1024
        except (ValueError, IndexError):
            pass
    if "MemTotal" in mi:
        used = mi["MemTotal"] - mi.get("MemAvailable", 0)
        p = 100.0 * used / mi["MemTotal"]
        rows.append(row("Memory", "ok" if p < 85 else ("warn" if p < 95 else "bad"), "%.0f%%" % p,
                        "%s used of %s, %s available" % (human_bytes(used), human_bytes(mi["MemTotal"]),
                                                         human_bytes(mi.get("MemAvailable", 0)))))
        data["mem_pct"] = round(p, 1)
        st_ = mi.get("SwapTotal", 0)
        if st_:
            su = st_ - mi.get("SwapFree", 0)
            sp = 100.0 * su / st_
            rows.append(row("Swap", "ok" if sp < 50 else ("warn" if sp < 90 else "bad"), "%.0f%%" % sp,
                            "%s used of %s" % (human_bytes(su), human_bytes(st_))))
            data["swap_pct"] = round(sp, 1)
        else:
            rows.append(row("Swap", "info", "none", "no swap configured"))
    try:
        up = float(read("/proc/uptime").split()[0])
        data["uptime_s"] = int(up)
        rows.append(row("Uptime", "ok", human_dur(up), "kernel " + os.uname().release))
    except (ValueError, IndexError):
        pass

    top_cpu = sorted(procs, key=lambda p: p["cpu"], reverse=True)[:5]
    top_mem = sorted(procs, key=lambda p: p["rss"], reverse=True)[:5]
    data["top_cpu"] = top_cpu
    data["top_mem"] = [dict(p, rss_h=human_bytes(p["rss"])) for p in top_mem]
    lines = ["top CPU: " + ", ".join("%s %.0f%%" % (p["name"], p["cpu"]) for p in top_cpu),
             "top mem: " + ", ".join("%s %s" % (p["name"], human_bytes(p["rss"])) for p in top_mem)]
    return section("system", "System", rows, lines, data)


def probe_disks():
    rows, data = [], []
    seen = set()
    mounts = []
    for ln in read("/proc/mounts").splitlines():
        p = ln.split()
        if len(p) < 3:
            continue
        dev, mnt, fs = p[0], p[1].replace("\\040", " "), p[2]
        if fs not in REAL_FSTYPES or mnt.startswith(("/snap", "/var/lib/docker", "/run/user")) \
                or dev in seen:
            continue
        seen.add(dev)
        mounts.append((dev, mnt, fs))

    def stat(m):
        return m, os.statvfs(m[1])

    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(stat, m) for m in mounts]
        for fut in futs:
            try:
                (dev, mnt, fs), sv = fut.result(timeout=3)
            except Exception:
                continue
            total = sv.f_blocks * sv.f_frsize
            if total == 0:
                continue
            free = sv.f_bavail * sv.f_frsize
            used = total - sv.f_bfree * sv.f_frsize
            p = 100.0 * used / (used + free) if used + free else 0
            st = "ok" if p < 85 else ("warn" if p < 95 else "bad")
            rows.append(row(mnt, st, "%.0f%%" % p, "%s used, %s free of %s (%s)" % (
                human_bytes(used), human_bytes(free), human_bytes(total), fs)))
            data.append({"mount": mnt, "fs": fs, "pct": round(p, 1), "total": total, "free": free})
    if not rows:
        rows.append(row("disks", "warn", "unknown", "no real filesystems found"))
    return section("disks", "Disks", rows, data={"mounts": data})


def probe_temps():
    rows, data = [], []
    rc, so, err = run(["sensors", "-j"], timeout=4)
    readings = []
    fans = []
    if rc == 0 and so.strip():
        try:
            j = json.loads(so)
        except ValueError:
            j = {}
        for chip, feats in j.items():
            if not isinstance(feats, dict):
                continue
            for feat, subs in feats.items():
                if not isinstance(subs, dict):
                    continue
                for k, v in subs.items():
                    m = re.match(r"(temp\d+)_input$", k)
                    if m and isinstance(v, (int, float)):
                        pre = m.group(1)
                        hi = subs.get(pre + "_max")
                        crit = subs.get(pre + "_crit")
                        hi = hi if isinstance(hi, (int, float)) and 0 < hi < 200 else None
                        crit = crit if isinstance(crit, (int, float)) and 0 < crit < 200 else None
                        readings.append((chip.split("-")[0], feat, float(v), hi, crit))
                    m = re.match(r"fan\d+_input$", k)
                    if m and isinstance(v, (int, float)):
                        fans.append("%s %d RPM" % (feat, v))
    else:
        # fallback: kernel thermal zones (no lm-sensors)
        base = "/sys/class/thermal"
        try:
            zones = sorted(z for z in os.listdir(base) if z.startswith("thermal_zone"))
        except OSError:
            zones = []
        for z in zones:
            t = read(os.path.join(base, z, "temp")).strip()
            if t.lstrip("-").isdigit():
                readings.append(("thermal", read(os.path.join(base, z, "type")).strip() or z,
                                 int(t) / 1000.0, None, None))
    if not readings:
        rows.append(row("sensors", "info", "n/a", err.strip() or "no temperature sensors readable"))
        return section("temps", "Temperatures", rows)
    by_chip = {}
    for chip, feat, v, hi, crit in readings:
        lim = hi or crit
        if crit and v >= crit:
            st = "bad"
        elif lim and v >= lim:
            st = "bad"
        elif lim and v >= lim - 10:
            st = "warn"
        elif not lim and v >= 90:
            st = "warn"
        else:
            st = "ok"
        data.append({"chip": chip, "label": feat, "c": v, "high": hi, "crit": crit, "status": st})
        cur = by_chip.get(chip)
        if cur is None or RANK[st] > RANK[cur[3]] or (RANK[st] == RANK[cur[3]] and v > cur[1]):
            by_chip[chip] = (feat, v, lim, st)
    for chip, (feat, v, lim, st) in sorted(by_chip.items()):
        rows.append(row(chip, st, "%.0f°C" % v, "hottest: %s%s" % (feat, (", limit %.0f°C" % lim) if lim else "")))
    lines = ["fans: " + ", ".join(fans)] if fans else []
    return section("temps", "Temperatures", rows, lines, {"readings": data, "fans": fans})


def probe_gpu():
    rows, data = [], []
    if shutil.which("nvidia-smi"):
        rc, so, err = run(["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                           "--format=csv,noheader,nounits"], timeout=5)
        if rc == 0:
            for ln in so.strip().splitlines():
                p = [x.strip() for x in ln.split(",")]
                if len(p) >= 5:
                    data.append({"name": p[0], "util": p[1], "mem_used_mb": p[2], "mem_total_mb": p[3], "temp": p[4]})
                    rows.append(row(p[0], "ok", "%s%%" % p[1], "VRAM %s/%s MiB, %s°C" % (p[2], p[3], p[4])))
        else:
            rows.append(row("nvidia-smi", "warn", "error", (err or so).strip()[:120]))
    # AMD / other DRM GPUs via sysfs (read-only)
    drm = "/sys/class/drm"
    try:
        cards = sorted(c for c in os.listdir(drm) if re.match(r"card\d+$", c))
    except OSError:
        cards = []
    for c in cards:
        dev = os.path.join(drm, c, "device")
        busy = read(os.path.join(dev, "gpu_busy_percent")).strip()
        if not busy:
            continue
        vendor = read(os.path.join(dev, "vendor")).strip()
        name = {"0x1002": "AMD GPU", "0x8086": "Intel GPU"}.get(vendor, "GPU") + " (%s)" % c
        det = ""
        vu, vt = read(os.path.join(dev, "mem_info_vram_used")).strip(), read(os.path.join(dev, "mem_info_vram_total")).strip()
        if vu.isdigit() and vt.isdigit() and int(vt):
            det = "VRAM %s of %s" % (human_bytes(int(vu)), human_bytes(int(vt)))
        rows.append(row(name, "ok", busy + "%", det))
        data.append({"name": name, "util": busy})
    if not rows:
        return None
    return section("gpu", "GPU", rows, data={"gpus": data})


def _bitcoin_cli(args, timeout=5):
    rc, so, err = run(["bitcoin-cli"] + args, timeout=timeout)
    return rc, so, err


def probe_bitcoin(sd_sys, sd_user, ports):
    rows, data = [], {}
    btc = sd_sys.get("bitcoind.service", {})
    rows.append(svc_row("bitcoind", btc, "bitcoind" in proc_names()))
    if shutil.which("bitcoin-cli") is None:
        rows.append(row("  RPC", "bad", "n/a", "bitcoin-cli not installed"))
    else:
        rc, so, err = _bitcoin_cli(["getblockchaininfo"])
        info = None
        if rc == 0:
            try:
                info = json.loads(so)
            except ValueError:
                info = None
        if info:
            b, h = info.get("blocks", 0), info.get("headers", 0)
            data.update(blocks=b, headers=h, ibd=info.get("initialblockdownload"),
                        progress=info.get("verificationprogress"))
            rc2, so2, _ = _bitcoin_cli(["getconnectioncount"], timeout=3)
            peers = so2.strip() if rc2 == 0 else "?"
            data["peers"] = peers
            if b == h and not info.get("initialblockdownload"):
                rows.append(row("  chain", "ok", "synced", "block %s, %s peers" % (b, peers)))
            else:
                rows.append(row("  chain", "warn", "syncing", "block %s of %s (%.2f%%), %s peers" % (
                    b, h, 100 * float(info.get("verificationprogress") or 0), peers)))
        else:
            msg = (err or so).strip().splitlines()
            rows.append(row("  RPC", "bad", "not responding", redact(msg[-1] if msg else "no reply", 100)))
    # electrs may be a system or a user unit
    el = sd_sys.get("electrs.service", {})
    if el.get("ActiveState") != "active" and sd_user.get("electrs.service", {}).get("ActiveState") == "active":
        el = sd_user["electrs.service"]
    lis = [p for p in ports if p["port"] == 50001 and p["proto"] == "tcp"]
    det = ("listening :50001 (%s)" % ", ".join(sorted({p["scope"] for p in lis}))) if lis else "not listening on :50001"
    r = svc_row("electrs", el, "electrs" in proc_names(), det)
    if r["status"] == "ok" and not lis:
        r["status"], r["state"] = "warn", "up"
    rows.append(r)
    return section("bitcoin", "Bitcoin", rows, data=data)


def probe_monero(sd_sys):
    rows, data = [], {}
    rows.append(svc_row("monerod", sd_sys.get("monerod.service", {}), "monerod" in proc_names()))
    try:
        req = urllib.request.Request("http://127.0.0.1:18081/get_info")
        with urllib.request.urlopen(req, timeout=3) as r:
            mi = json.loads(r.read(200000).decode("utf-8", "replace"))
        h = mi.get("height")
        th = mi.get("target_height") or h
        conns = "%s out / %s in" % (mi.get("outgoing_connections_count", "?"), mi.get("incoming_connections_count", "?"))
        data.update(height=h, target=th, synchronized=mi.get("synchronized"))
        if mi.get("synchronized"):
            rows.append(row("  chain", "ok", "synced", "height %s, peers %s" % (h, conns)))
        else:
            rows.append(row("  chain", "warn", "syncing", "height %s of %s, peers %s" % (h, th, conns)))
    except Exception as e:
        rows.append(row("  RPC", "bad", "not responding", "127.0.0.1:18081 " + type(e).__name__))
    return section("monero", "Monero", rows, data=data)


def probe_docker(sd_sys):
    rows, data = [], []
    rows.append(svc_row("docker", sd_sys.get("docker.service", {}), "dockerd" in proc_names()))
    rc, so, err = run(["docker", "ps", "-aq", "--no-trunc"], timeout=5)
    if rc != 0:
        rows.append(row("containers", "bad", "unreadable", (err or so).strip().splitlines()[-1][:120] if (err or so).strip() else "docker ps failed"))
        for label, name in EXPECTED_CONTAINERS:
            rows.append(row(label, "bad", "unknown", name))
        return section("docker", "Docker", rows, data={"containers": data})
    ids = so.split()
    by_name = {}
    if ids:
        # --format pulls only these fields, so env/labels/healthcheck logs never leave docker
        fmt = "{{.Name}}\t{{.State.Status}}\t{{if .State.Health}}{{.State.Health.Status}}{{end}}\t" \
              "{{.RestartCount}}\t{{.State.ExitCode}}\t{{.Config.Image}}\t{{.State.StartedAt}}"
        rc, so, err = run(["docker", "inspect", "--format", fmt] + ids, timeout=8)
        for ln in so.splitlines():
            f = ln.split("\t")
            if len(f) < 7:
                continue
            name = f[0].lstrip("/")
            try:
                rcnt, ec = int(f[3]), int(f[4])
            except ValueError:
                rcnt, ec = 0, None
            by_name[name] = {"name": name, "status": f[1] or "?", "health": f[2] or None, "restarts": rcnt,
                             "exit_code": ec, "image": f[5].split("@")[0], "started": f[6][:19]}

    def crow(label, c, expected):
        s, h, rcnt = c["status"], c["health"], c["restarts"] or 0
        det = []
        if h:
            det.append(h)
        if rcnt:
            det.append("%d restarts" % rcnt)
        if s == "running":
            if h == "unhealthy":
                stt = "bad"
            elif h == "starting" or rcnt > 5:
                stt = "warn"
            else:
                stt = "ok"
            word = "up"
        elif s == "restarting":
            stt, word = "bad", "RESTARTING"
        elif s in ("exited", "dead", "created"):
            det.insert(0, "exit %s" % c["exit_code"])
            if expected:
                stt, word = "bad", "DOWN"
            else:
                stt, word = ("off" if c["exit_code"] == 0 else "warn"), "stopped"
        else:
            stt, word = ("bad" if expected else "warn"), s
        if label.strip() != c["name"]:
            det.append(c["name"])
        return row(label, stt, word, ", ".join(det))

    listed = set()
    for label, name in EXPECTED_CONTAINERS:
        listed.add(name)
        if name in by_name:
            rows.append(crow(label, by_name[name], True))
        else:
            rows.append(row(label, "bad", "missing", name))
    others = sorted(n for n in by_name if n not in listed)
    for n in others:
        r = crow(n, by_name[n], False)
        r["group"] = "extra"
        rows.append(r)
    data = list(by_name.values())
    run_n = sum(1 for c in data if c["status"] == "running")
    lines = ["%d containers: %d running, %d stopped" % (len(data), run_n, len(data) - run_n)]
    return section("docker", "Docker", rows, lines, {"containers": data})


def probe_services(sd_sys):
    """Common network services. Only the ones installed on this host are listed."""
    rows = []
    tor = sd_sys.get("tor@default.service", {})
    if tor.get("ActiveState") != "active":
        tor = sd_sys.get("tor.service", {})
    wanted = [
        ("Tailscale", sd_sys.get("tailscaled.service", {}), "tailscaled"),
        ("Caddy", sd_sys.get("caddy.service", {}), "caddy"),
        ("Tor", tor, "tor"),
        ("OpenSMTPD", sd_sys.get("opensmtpd.service", {}), "smtpd"),
    ]
    for label, unit, proc in wanted:
        if unit.get("LoadState") == "loaded" or proc in proc_names():
            rows.append(svc_row(label, unit, proc in proc_names()))
    for unit in CONFIG["services"]:
        rows.append(svc_row(unit.replace(".service", ""), sd_sys.get(unit, {})))
    if not rows:
        return None
    return section("services", "Network services", rows)


def probe_tailscale():
    rows, data = [], {}
    rc, so, err = run(["tailscale", "status", "--json"], timeout=4)
    if rc == 127:
        return section("tailscale", "Tailscale", [row("tailscale", "bad", "missing", "CLI not installed")])
    try:
        j = json.loads(so)
    except ValueError:
        return section("tailscale", "Tailscale", [row("tailscale", "bad", "no status", (err or "").strip()[:120])])
    bs = j.get("BackendState", "?")
    me = j.get("Self") or {}
    ok = bs == "Running" and me.get("Online", True)
    ips = me.get("TailscaleIPs") or []
    data.update(backend=bs, online=me.get("Online"), dns_name=(me.get("DNSName") or "").rstrip("."),
                ip4=next((i for i in ips if ":" not in i), ""))
    rows.append(row("connection", "ok" if ok else "bad", "connected" if ok else bs,
                    ("%s  %s" % (data["dns_name"] or me.get("HostName", ""), data["ip4"])).strip()))
    peers = list((j.get("Peer") or {}).values())
    on = sum(1 for p in peers if p.get("Online"))
    data.update(peers=len(peers), peers_online=on)
    rows.append(row("peers", "ok", "%d/%d online" % (on, len(peers)), "%d offline" % (len(peers) - on)))
    ex = [p for p in peers if p.get("ExitNode")]
    ens = j.get("ExitNodeStatus")
    if ex or ens:
        p = ex[0] if ex else {}
        name = (p.get("DNSName") or p.get("HostName") or "exit node").split(".")[0]
        online = p.get("Online", (ens or {}).get("Online", True))
        rows.append(row("exit node", "ok" if online else "bad", "in use", name + ("" if online else " (OFFLINE)")))
        data["exit_node"] = name
    else:
        rows.append(row("exit node", "info", "none", "traffic goes out directly"))
        data["exit_node"] = None
    if me.get("ExitNodeOption"):
        rows.append(row("offers exit", "info", "yes", "this node can be used as an exit node"))
    hw = j.get("Health") or []
    for h in hw[:3]:
        rows.append(row("health", "warn", "warning", redact(str(h), 140)))
    v = j.get("Version", "")
    lines = ["tailscale " + v.split("-")[0]] if v else []
    return section("tailscale", "Tailscale", rows, lines, data)


def _tcp_reach(host, ports=(53, 443, 80), timeout=1.5):
    """Reachability without ICMP: a TCP connect that succeeds OR is refused proves the host answered."""
    for port in ports:
        t0 = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True, "tcp/%d %.0f ms" % (port, (time.monotonic() - t0) * 1000)
        except ConnectionRefusedError:
            return True, "tcp/%d refused (host up) %.0f ms" % (port, (time.monotonic() - t0) * 1000)
        except OSError:
            continue
    return False, ""


def _ping(host, timeout=2):
    rc, so, err = run(["ping", "-n", "-c", "1", "-W", str(timeout), host], timeout=timeout + 1)
    if rc == 0:
        m = re.search(r"time=([0-9.]+)", so)
        return True, ("ping " + m.group(1) + " ms") if m else "ping ok"
    if rc in (124, 126, 127) or "permitted" in err or "socket" in err.lower():
        return _tcp_reach(host)  # ping missing or not allowed (e.g. under NoNewPrivileges)
    return False, ""


def _dns(name, timeout=3):
    box = {}

    def go():
        try:
            box["r"] = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
        except Exception as e:
            box["e"] = type(e).__name__
    t = threading.Thread(target=go, daemon=True)
    t0 = time.monotonic()
    t.start()
    t.join(timeout)
    ms = (time.monotonic() - t0) * 1000
    if "r" in box:
        return True, "%.0f ms" % ms
    return False, box.get("e", "timed out")


def probe_network():
    rows, data = [], {}
    rc, so, _ = run(["ip", "-j", "addr"], timeout=3)
    ifs = []
    try:
        ifs = json.loads(so) if rc == 0 else []
    except ValueError:
        pass
    hidden = 0
    data["interfaces"] = []
    for i in ifs:
        n = i.get("ifname", "")
        if n == "lo":
            continue
        if n.startswith(("veth", "br-", "docker")):
            hidden += 1
            continue
        flags = i.get("flags", [])
        oper = i.get("operstate", "")
        up = "UP" in flags and ("LOWER_UP" in flags or oper == "UP")
        v4 = [a["local"] + "/" + str(a.get("prefixlen", "")) for a in i.get("addr_info", []) if a.get("family") == "inet"]
        v6g = sum(1 for a in i.get("addr_info", []) if a.get("family") == "inet6" and a.get("scope") == "global")
        data["interfaces"].append({"name": n, "up": up, "ipv4": v4, "ipv6_global": v6g})
        if up:
            rows.append(row(n, "ok", "up", (" ".join(v4) or "no IPv4") + ("  +%d IPv6" % v6g if v6g else "")))
        else:
            rows.append(row(n, "off", "down", "no carrier" if "NO-CARRIER" in flags else oper.lower()))
    if hidden:
        rows.append(row("docker links", "info", str(hidden), "bridges/veths (hidden)"))
    rc, so, _ = run(["ip", "-j", "route", "show", "default"], timeout=3)
    gw = None
    try:
        routes = json.loads(so) if rc == 0 else []
    except ValueError:
        routes = []
    if routes:
        r0 = routes[0]
        gw = r0.get("gateway")
        rows.append(row("default route", "ok", "yes", "via %s dev %s" % (gw or "-", r0.get("dev", "?"))))
        data["gateway"] = gw
    else:
        rows.append(row("default route", "bad", "none", "no default route"))
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        f_dns = ex.submit(_dns, "ubuntu.com")
        f_ping = ex.submit(_ping, "1.1.1.1")
        f_http = ex.submit(run, ["curl", "-sS", "-o", "/dev/null", "-m", "4", "-w", "%{http_code} %{time_total}",
                                 "http://connectivity-check.ubuntu.com/"], 5)
        f_gw = ex.submit(_ping, gw) if gw else None
        ok, det = f_dns.result()
        rows.append(row("DNS", "ok" if ok else "bad", "resolves" if ok else "FAILING", "ubuntu.com " + det))
        pok, pdet = f_ping.result()
        hrc, hso, herr = f_http.result()
        code = hso.split()[0] if hso else ""
        hok = hrc == 0 and code.startswith(("2", "3"))
        if hok or pok:
            det = []
            if pok:
                det.append("1.1.1.1 " + pdet)
            if hok:
                det.append("HTTP %s in %.0f ms" % (code, float(hso.split()[1]) * 1000))
            rows.append(row("internet", "ok" if (hok and pok) else "warn", "reachable", ", ".join(det)))
        else:
            rows.append(row("internet", "bad", "UNREACHABLE", (herr.strip().splitlines() or ["ping+http failed"])[-1][:100]))
        data["internet"] = bool(hok or pok)
        if f_gw:
            gok, gdet = f_gw.result()
            rows.append(row("LAN gateway", "ok" if gok else "warn", "replies" if gok else "no reply",
                            gdet if gok else "no ping/TCP reply (may be blocked, or exit node without LAN access)"))
    return section("network", "Network", rows, data=data)


def read_ports():
    rc, so, _ = run(["ss", "-tulnH"], timeout=3)
    res = []
    for ln in so.splitlines():
        p = ln.split()
        if len(p) < 5:
            continue
        proto, local = p[0], p[4]
        addr, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        res.append({"proto": proto, "addr": addr, "port": int(port), "scope": addr_class(addr)})
    return res


def probe_ports(ports):
    rows = []
    seen = set()
    for p in sorted(ports, key=lambda p: p["port"]):
        if p["scope"] not in ("all", "lan", "other"):
            continue
        if p["proto"] == "udp" and p["port"] > 32767:
            continue
        key = (p["proto"], p["port"])
        if key in seen:
            continue
        seen.add(key)
        exp = EXPECTED_LAN_PORTS.get(p["port"])
        where = "all interfaces" if p["scope"] == "all" else "LAN address"
        rows.append(row("%s %d" % (p["proto"], p["port"]), "ok" if exp else "warn",
                        "expected" if exp else "UNEXPECTED", "%s%s" % (where, " — " + exp if exp else "")))
    if not rows:
        rows.append(row("none", "ok", "", "nothing listening beyond localhost/docker/tailnet"))
    return section("ports", "Reachable from LAN / internet", rows,
                   ["not localhost, Docker-internal, or tailnet. expected: " +
                    ", ".join("%d %s" % kv for kv in EXPECTED_LAN_PORTS.items())])


def probe_failed():
    rows = []
    for label, extra in (("system", []), ("user", ["--user"])):
        rc, so, err = run(["systemctl"] + extra + ["--failed", "--no-legend", "--plain", "--no-pager"], timeout=4)
        if rc not in (0, 1) or (rc != 0 and not so):
            rows.append(row(label, "info", "n/a", (err.strip().splitlines() or ["systemctl unavailable"])[-1][:100]))
            continue
        units = [ln.split()[0] for ln in so.splitlines() if ln.strip()]
        if units:
            rows.append(row(label, "bad", "%d failed" % len(units), ", ".join(units[:8])))
        else:
            rows.append(row(label, "ok", "0 failed", ""))
    return section("failed", "Failed systemd units", rows)


def _apt_updates():
    rc, so, err = run(["apt", "list", "--upgradable"], timeout=20)
    if rc != 0:
        return None
    pk = [ln for ln in so.splitlines() if "/" in ln and "upgradable" in ln]
    return {"count": len(pk), "security": sum(1 for ln in pk if "-security" in ln)}


def probe_updates():
    rows = []
    up = CACHE.get("apt", 900, _apt_updates)
    if up is None:
        rows.append(row("apt updates", "info", "n/a", "apt not available"))
    else:
        st = "ok" if up["count"] == 0 else ("warn" if up["security"] else "info")
        rows.append(row("apt updates", st, str(up["count"]),
                        "%d security; list as of last apt update" % up["security"]))
    if os.path.exists("/var/run/reboot-required"):
        pk = read("/var/run/reboot-required.pkgs").split()
        rows.append(row("reboot", "warn", "REQUIRED", ", ".join(sorted(set(pk))[:6])))
    else:
        rows.append(row("reboot", "ok", "not needed"))
    return section("updates", "Updates", rows, data={"apt": up})


def probe_errors():
    rows, lines = [], []
    rc, so, err = run(["journalctl", "-p", "err", "-b", "--no-pager", "-q", "-o", "short"], timeout=6)
    if rc == 127 or (rc != 0 and not so):
        return section("errors", "Recent errors (this boot)",
                       [row("journal", "info", "n/a", (err.strip().splitlines() or ["journal unavailable"])[-1][:100])])
    all_l = [ln for ln in so.splitlines() if ln.strip()]
    rc2, so2, _ = run(["journalctl", "-p", "err", "--since", "-1h", "--no-pager", "-q", "-o", "cat"], timeout=4)
    recent = len([ln for ln in so2.splitlines() if ln.strip()])
    rows.append(row("since boot", "info", str(len(all_l)), "priority err or worse"))
    rows.append(row("last hour", "warn" if recent >= 100 else ("info" if recent else "ok"), str(recent),
                    "100+ per hour turns this yellow" if recent else ""))
    lines = [redact(ln, 150) for ln in all_l[-5:]]
    return section("errors", "Recent errors (this boot)", rows, lines, {"boot": len(all_l), "hour": recent})


# ----------------------------------------------------------------- main entry
SYS_UNITS = (["bitcoind.service", "electrs.service", "monerod.service", "docker.service",
              "tailscaled.service", "caddy.service", "tor.service", "tor@default.service",
              "opensmtpd.service"] + list(CONFIG["system_units"]) + list(CONFIG["services"]))
USER_UNITS = ["electrs.service"] + list(CONFIG["user_units"])


def wait_for_bitcoind(seconds=120, on_wait=None):
    """If bitcoind is running but RPC isn't up yet, wait for it."""
    if shutil.which("bitcoin-cli") is None:
        return
    rc, _, _ = _bitcoin_cli(["getblockchaininfo"], timeout=5)
    if rc == 0:
        return
    st = sd_show(["bitcoind.service"]).get("bitcoind.service", {})
    if st.get("ActiveState") not in ("active", "activating"):
        return
    if on_wait:
        on_wait()
    _bitcoin_cli(["-rpcwait", "-rpcwaittimeout=%d" % seconds, "getblockcount"], timeout=seconds + 5)


def collect():
    global _PROC_NAMES
    _PROC_NAMES = None
    t0 = time.monotonic()
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        f_sys = ex.submit(sd_show, SYS_UNITS)
        f_usr = ex.submit(sd_show, USER_UNITS, True)
        f_ports = ex.submit(read_ports)
        indep = {
            "disks": ex.submit(probe_disks),
            "temps": ex.submit(probe_temps),
            "gpu": ex.submit(probe_gpu),
            "tailscale": ex.submit(probe_tailscale),
            "network": ex.submit(probe_network),
            "failed": ex.submit(probe_failed),
            "updates": ex.submit(probe_updates),
            "errors": ex.submit(probe_errors),
        }
        cpu_pct, procs = sample_cpu(0.5)  # main thread samples while probes run

        def safe(f, default):
            try:
                return f.result(timeout=25)
            except Exception:
                return default
        sd_sys, sd_usr, ports = safe(f_sys, {}), safe(f_usr, {}), safe(f_ports, [])
        dep = {
            "bitcoin": ex.submit(probe_bitcoin, sd_sys, sd_usr, ports),
            "monero": ex.submit(probe_monero, sd_sys),
            "docker": ex.submit(probe_docker, sd_sys),
            "services": ex.submit(probe_services, sd_sys),
        }
        sections = {"system": probe_system(cpu_pct, procs, sd_sys), "ports": probe_ports(ports)}
        for k, f in list(indep.items()) + list(dep.items()):
            try:
                sections[k] = f.result(timeout=30)
            except Exception as e:
                sections[k] = section(k, k.capitalize(), [row(k, "warn", "probe error", type(e).__name__ + ": " + str(e)[:100])])
    # Sections for software this host does not run are skipped instead of shown red.
    if not (shutil.which("bitcoin-cli") or sd_sys.get("bitcoind.service", {}).get("LoadState") == "loaded"):
        sections.pop("bitcoin", None)
    if sd_sys.get("monerod.service", {}).get("LoadState") != "loaded" and "monerod" not in proc_names():
        sections.pop("monero", None)
    if not shutil.which("docker"):
        sections.pop("docker", None)
    if not shutil.which("tailscale"):
        sections.pop("tailscale", None)
    order = ["system", "disks", "temps", "gpu", "bitcoin", "monero", "docker", "services",
             "tailscale", "network", "ports", "failed", "updates", "errors"]
    secs = [sections[k] for k in order if sections.get(k)]
    overall = worst(s["status"] for s in secs)
    problems = [{"section": s["title"], "name": r["name"].strip(), "status": r["status"], "state": r["state"]}
                for s in secs for r in s["rows"] if r["status"] in ("warn", "bad")]
    return {
        "schema": SCHEMA,
        "host": socket.gethostname(),
        "title": os.environ.get("AEGIS_TITLE") or CONFIG["title"],
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "generated_human": time.strftime("%a %b %d %Y, %I:%M:%S %p %Z"),
        "elapsed_s": round(time.monotonic() - t0, 2),
        "overall": overall,
        "problems": problems,
        "sections": secs,
    }


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="read-only status collector")
    ap.add_argument("--json", action="store_true", help="print JSON (default)")
    a = ap.parse_args()
    json.dump(collect(), sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")
