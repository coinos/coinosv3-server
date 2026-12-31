#!/usr/bin/env python3
"""coinos-guard: funds-safety and active-exploit monitor (2026-12-06).

Replaces the pile of desk cron monitors lost in the 2026-12-04 rebuild
(solvency-watch, float-monitor, bcln-balance-monitor, exploit-watch, ...)
with one root cron job per host that knows the CURRENT layout:

  desk  v2: hot wallet bitcoind `coinos3`, Lightning node `v2ln`, ledger in
        valkey `db`; nobal (systemd) is the withdrawal circuit breaker.
  cs    v3: ark2.coinos.io (ark2-captaind/-pg/-ln/-watchmand), the old
        ark.coinos.io watchtower (coins still live until migrated), the
        migrator, the names registrar.

What it watches, chosen for what actually cost money:
  * outflow nobody asked for: every coinos3 send and every v2ln payment
    must belong to a v2 payment record (Dec 4: stolen keys emptied the
    wallets directly, no app involved).
  * custody vs ledger flow: hot custody may only fall by what users
    withdrew plus fees (catches what the per-tx match can't, e.g. node
    on-chain withdrawals, channel games).
  * ledger integrity: total user balances may only move by what the
    payment records explain (catches credit bugs / direct db writes),
    and no balance may go negative.
  * takeover waves: per-account and total external withdrawal velocity,
    and many accounts emptied within an hour (Nov 26 pattern).
  * nobal alive, and any failsafe lock it trips.
  * Ark money path on cs: ark2 rounds wallet / vtxo pool, stuck Lightning
    sends, captaind risk lines, both watchtowers' sync, migrator holds and
    float, names forwarder.
  * disk space on both hosts.
  * host tripwires: SSH logins by an unknown key or by password, new
    containers, firewall/sudoers/passwd/authorized_keys changes.

It only alerts; it never freezes accounts (the old LLM watcher froze many
real users). Alerts go as NIP-17 DMs from the host's guard key to Adam (and to
Telegram if /etc/coinos-guard/telegram holds "<bot token>\\n<chat id>").
State changes alert once, then remind every 6 h while still bad; one-off
events alert once. A daily summary at 16:00 UTC doubles as a dead-man signal.

  coinos-guard desk|cs            one tick (cron, every 5 min)
  coinos-guard desk|cs --dry      run checks, print alerts, send nothing (own state file)
  coinos-guard desk|cs --test     send a test DM
  coinos-guard desk|cs --profile  publish the guard key's kind 0
"""
import hashlib, json, os, re, subprocess, sys, time, traceback

HOST = sys.argv[1] if len(sys.argv) > 1 else ""
ARGS = set(sys.argv[2:])
DRY = "--dry" in ARGS
ETC = "/etc/coinos-guard"
STATE_FILE = f"/var/lib/coinos-guard/{HOST}{'.dry' if DRY else ''}.json"
LOG_FILE = "/var/log/coinos-guard.log"
ADAM = "98ae4da926c471c23fd12d1ebdd5839ba82917baa618e184e0c9916d93dcf4f7"
RELAYS = "wss://relay.coinos.io,wss://messages.coinos.io"
REMIND = 6 * 3600
NOW = time.time()

# where the sender runs: a container that has bun + nostr-tools
SENDER = {
    "desk": ("app", "/home/bun/app", "/home/bun/app/.guard-send.js"),
    "cs": ("names", "/app", "/app/guard/send.js"),
}

# ---- tunables -------------------------------------------------------------
CUSTODY_DROP_SAT = 200_000      # unexplained hot-custody drop, net of earlier surplus
CUSTODY_CARRY_S = 24 * 3600     # how long an unexplained custody surplus/deficit is kept for netting
LEDGER_TICK_SAT = 100_000       # unexplained ledger change on one account ...
LEDGER_SETTLE_S = 900           # ... that has not cancelled out within this long
RECORD_LOOKBACK_S = 2 * 3600    # payment records are matched by id within this window
LEDGER_DAY_SAT = 500_000        # ... accumulated over a UTC day
USER_HOUR_SAT = 3_000_000       # one account's external withdrawals in 60 min
TOTAL_HOUR_SAT = 15_000_000     # all external withdrawals in 60 min
EMPTIED_MIN_SAT = 100_000       # a withdrawal that left <20% behind, at least this big
EMPTIED_ACCOUNTS = 5            # ... by this many accounts in 60 min
ROUNDS_LOW_SAT = 1_000_000      # ark2 rounds wallet
MIGRATOR_FLOAT_LOW = 1_000_000
WATCHMAN_LAG = 6                # blocks
DISK_LOW_GB = 25                # free space ordinary (non-root) processes can use


def log(m):
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {HOST} {m}"
    print(line, flush=True)
    if not DRY:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")


def sh(cmd, timeout=60, input=None):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout, input=input)
    if r.returncode != 0:
        raise RuntimeError(f"{cmd if isinstance(cmd, str) else ' '.join(cmd)[:120]}: {r.stderr.strip()[:300]}")
    return r.stdout


def jsh(cmd, timeout=60):
    return json.loads(sh(cmd, timeout))


def fmt(n):
    return f"{int(round(n)):,}"


def nft_stable(text):
    """The ruleset minus what Docker rewrites on every container start: its
    DOCKER* chains (port DNAT, per-container accepts) and the raw-table drop it
    adds per container IP. DOCKER-USER stays (that is where rules get added by
    hand), and so do the host's own tables, base chains and per-network
    masquerades (those change only when a network is created)."""
    out, skip = [], False
    for line in text.splitlines():
        s = line.strip()
        if skip:
            skip = s != "}"
            continue
        m = re.match(r"chain (\S+) \{", s)
        if m and m.group(1).startswith("DOCKER") and m.group(1) != "DOCKER-USER":
            skip = True
            continue
        if re.fullmatch(r'ip6? daddr \S+ iifname != "\S+" (counter )?drop', s):
            continue
        out.append(line)
    return "\n".join(out)


def file_hash(paths):
    h = hashlib.sha256()
    for p in paths:
        try:
            with open(p, "rb") as f:
                h.update(p.encode() + b"\0" + f.read())
        except FileNotFoundError:
            h.update(p.encode() + b"\0missing")
    return h.hexdigest()[:16]


# ---- state + alert plumbing ----------------------------------------------
try:
    with open(STATE_FILE) as f:
        S = json.load(f)
except Exception:
    S = {}
S.setdefault("checks", {})
FIRST = "ts" not in S
alerts = []          # messages to send this tick
summary = {}         # numbers for the daily summary / log line


def check(key, bad, msg, ok_msg="", remind=True):
    """Level check: alert on transitions, remind while bad."""
    p = S["checks"].get(key, {"bad": False, "at": 0})
    if bad != p["bad"]:
        if bad or ok_msg:
            alerts.append(msg if bad else ok_msg)
        S["checks"][key] = {"bad": bad, "at": NOW}
    elif bad and remind and NOW - p["at"] > REMIND:
        alerts.append("(still) " + msg)
        S["checks"][key] = {"bad": True, "at": NOW}


def event(msg):
    """One-off: alert once."""
    alerts.append(msg)


def guarded(name, fn):
    """A check that keeps failing is itself an alert (3 ticks ≈ 15 min)."""
    try:
        fn()
        S.setdefault("fails", {}).pop(name, None)
    except Exception as e:
        n = S.setdefault("fails", {}).get(name, 0) + 1
        S["fails"][name] = n
        log(f"check {name} failed ({n}): {e}")
        if os.environ.get("GUARD_TRACE"):
            traceback.print_exc()
        if n == 3:
            event(f"⚠️ guard on {HOST}: the '{name}' check has failed 3 times in a row: {str(e)[:300]}")


# ---- disk space (both hosts) ----------------------------------------------
def disk():
    # f_bavail leaves out root's reserve: postgres and the relays hit zero first
    for mp in ["/"] + sorted(p for p in ("/mnt/sda", "/mnt/t9") if os.path.ismount(p)):
        st = os.statvfs(mp)
        gb = st.f_bavail * st.f_frsize / 1e9
        if mp == "/":
            summary["disk_free_gb"] = round(gb)
        check(f"disk:{mp}", gb < DISK_LOW_GB,
              f"🚨 {HOST}: only {gb:.0f} GB free on {mp}. The databases stop writing when it runs out.",
              f"✅ {HOST}: {gb:.0f} GB free on {mp} again.")


# ---- v2's backups and live copies (cs) --------------------------------------
V2_BACKUPS = "/mnt/t9/v2-backup"
V2_BACKUP_MAX_H = {"ln": 3, "db": 30, "arc": 30, "relay": 30}


def newest_age_h(files, kind, now):
    """Hours since the newest finished backup of this kind (None: there is none)."""
    t = [m for n, m in files if n.startswith(kind + "-") and n.endswith(".gpg")]
    return (now - max(t)) / 3600 if t else None


def cs_v2_backups():
    gone = not os.path.ismount("/mnt/t9")
    check("t9", gone, "🚨 cs: the external drive (/mnt/t9) has dropped off. v2's backups and live copies are stopped until it is mounted again.",
          "✅ cs: the external drive is back.")
    if gone:
        return
    files = [(e.name, e.stat().st_mtime) for e in os.scandir(V2_BACKUPS)]
    for kind, limit in V2_BACKUP_MAX_H.items():
        age = newest_age_h(files, kind, time.time())
        check(f"v2backup:{kind}", age is None or age > limit,
              f"⚠️ cs: v2's '{kind}' backup is " + ("missing" if age is None else f"{age:.0f} h old") + ". See /var/log/v2-backup.log on desk.",
              f"✅ cs: v2's '{kind}' backup is fresh again.")

    def lagging(key, up, what):
        n = 0 if up else S.setdefault("v2copy", {}).get(key, 0) + 1
        S.setdefault("v2copy", {})[key] = n
        check(f"v2copy:{key}", n >= 3, f"⚠️ cs: the live copy of v2's {what} has not been following desk for 15 minutes.",
              f"✅ cs: the live copy of v2's {what} follows desk again.")

    def out(cmd):
        try:
            return sh(cmd)
        except Exception:
            return ""
    lagging("db", "master_link_status:up" in out("docker exec db-standby valkey-cli info replication </dev/null"), "balances")
    lagging("pgcl", "streaming" in out("docker exec pgcl-standby psql -U lightning -d lightning -Atc 'select status from pg_stat_wal_receiver' </dev/null"), "older Lightning node (cl)")


# ---- host tripwires (both hosts) ------------------------------------------
def tripwires():
    # SSH logins: allowed key fingerprints live in /etc/coinos-guard/ssh-keys
    try:
        allowed = {l.split()[0] for l in open(f"{ETC}/ssh-keys") if l.strip() and not l.startswith("#")}
    except FileNotFoundError:
        allowed = set()
    since = S.get("ssh_since") or "-10min"
    since_arg = f"@{int(since)}" if isinstance(since, (int, float)) else since
    out = sh(["journalctl", "-u", "ssh", "-u", "sshd", "--since", since_arg, "--no-pager", "-o", "short-unix"], 30)
    S["ssh_since"] = int(NOW)
    for line in out.splitlines():
        m = re.search(r"Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: \S+ (SHA256:\S+))?", line)
        if not m:
            continue
        method, user, ip, fp = m.groups()
        if method != "publickey" or fp not in allowed:
            event(f"🚨 {HOST}: SSH login by {user} from {ip} using {method} {fp or ''} — not a known key. If this wasn't you, the host is compromised.")

    # new containers (names only: image rebuilds on deploy are normal)
    names = set(sh(["docker", "ps", "-a", "--format", "{{.Names}}"]).split())
    known = set(S.get("containers", []))
    if known and names - known:
        event(f"⚠️ {HOST}: new container(s): {', '.join(sorted(names - known))}. Expected only after a deploy you ran.")
    S["containers"] = sorted(names)

    # firewall + identity files
    nft = hashlib.sha256(nft_stable(sh(["nft", "-s", "list", "ruleset"])).encode()).hexdigest()[:16]
    ids = file_hash(["/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
                     "/root/.ssh/authorized_keys", "/home/adam/.ssh/authorized_keys"]
                    + sorted(os.path.join("/etc/sudoers.d", f) for f in os.listdir("/etc/sudoers.d"))
                    + sorted(os.path.join("/etc/ssh/sshd_config.d", f) for f in os.listdir("/etc/ssh/sshd_config.d")))
    for k, v, what in (("nft", nft, "firewall ruleset (nft)"), ("ids", ids, "passwd/group/sudoers/sshd_config/authorized_keys")):
        if S.get(k) and S[k] != v:
            event(f"⚠️ {HOST}: {what} changed. Fine if you just changed it; otherwise investigate.")
        S[k] = v


# ---- desk: v2 -----------------------------------------------------------------
def valkey(*args):
    return sh(["docker", "exec", "db", "valkey-cli", *args]).rstrip("\n")


def valkey_mget(keys):
    """MGET in batches through one valkey-cli pipe; returns list of str|None."""
    out = []
    for i in range(0, len(keys), 2000):
        chunk = keys[i:i + 2000]
        r = sh(["docker", "exec", "-i", "db", "valkey-cli", "--no-raw", "MGET", *chunk], 120)
        # --no-raw prints numbered lines: '1) "123"' or '1) (nil)'
        vals = []
        for l in r.splitlines():
            m = re.match(r'\s*\d+\) (?:"(.*)"|\(nil\))$', l)
            if m:
                vals.append(m.group(1))
        if len(vals) != len(chunk):
            raise RuntimeError(f"mget returned {len(vals)} of {len(chunk)}")
        out.extend(vals)
    return out


def valkey_mget_raw(keys):
    """MGET for JSON values (raw mode keeps quotes intact); one value per line."""
    out = []
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        r = sh(["docker", "exec", "db", "valkey-cli", "--raw", "MGET", *chunk], 120)
        lines = r.split("\n")
        out.extend((l if l else None) for l in lines[:len(chunk)])
    return out


def scan_sum(pattern):
    keys = [k for k in sh(["docker", "exec", "db", "valkey-cli", "--scan", "--pattern", pattern, "--count", "5000"], 120).split() if k]
    total, neg, vals = 0, [], {}
    for k, v in zip(keys, valkey_mget(keys)):
        n = int(v) if v and re.match(r"^-?\d+$", v) else 0
        total += n
        if n:
            vals[k.split(":", 1)[1]] = n
        if n < 0:
            neg.append((k, n))
    return total, neg, vals


def payments_since(ts_ms):
    """v2 payment records created after ts_ms (global list, newest first)."""
    res, idx = [], 0
    while idx < 20000:
        ids = valkey("lrange", "payments", str(idx), str(idx + 199)).split()
        if not ids:
            break
        idx += len(ids)
        done = False
        for raw in valkey_mget_raw([f"payment:{i}" for i in ids]):
            if not raw or not raw.startswith("{"):
                continue
            p = json.loads(raw)
            if int(p.get("created") or 0) <= ts_ms:
                done = True
                break
            res.append(p)
        if done:
            break
    return res


def num(x):
    try:
        return int(float(x or 0))
    except Exception:
        return 0


EXTERNAL = {"bitcoin", "lightning", "bolt12", "liquid"}


def custody():
    b = jsh(["docker", "exec", "bc", "bitcoin-cli", "-rpcwallet=coinos3", "getbalances"])["mine"]
    bc = round((b["trusted"] + b["untrusted_pending"] + b.get("immature", 0)) * 1e8)
    lf = jsh(["docker", "exec", "v2ln", "lightning-cli", "listfunds"])
    if not lf.get("channels"):
        raise RuntimeError("v2ln listfunds has no channels (node restarting?)")
    # While a channel open is unconfirmed, CLN lists the coins funding it both
    # as unspent (reserved) outputs and inside the new channel: count them once
    # (2026-12-08: a +2.5M then -2.5M "custody fell" pair for two opens).
    opening = any(c.get("state") in ("CHANNELD_AWAITING_LOCKIN", "DUALOPEND_AWAITING_LOCKIN") for c in lf["channels"])
    ln_out = sum(num(o["amount_msat"]) for o in lf["outputs"]
                 if o.get("status") != "spent" and not (opening and o.get("reserved"))) // 1000
    ln_ch = sum(num(c.get("our_amount_msat")) for c in lf["channels"]) // 1000
    chans = sorted(c.get("short_channel_id") or c.get("channel_id", "")[:16] for c in lf["channels"]
                   if c.get("state") in ("CHANNELD_NORMAL", "CHANNELD_AWAITING_LOCKIN", "DUALOPEND_AWAITING_LOCKIN"))
    return bc, ln_out + ln_ch, chans


def effect_of(p):
    """What a v2 payment record does to its account's balance+pending."""
    a = num(p.get("amount"))
    if a < 0:
        return a - num(p.get("fee")) - num(p.get("ourfee")) - num(p.get("tip"))
    # a receipt's record holds the tip apart from its amount; the balance got both
    return a + num(p.get("tip"))


def fee_refunds(rec_seen, recs):
    """Routing fee handed back when a send settles: v2 reserves the maximum
    fee, then rewrites the record with the fee really paid and returns the
    rest to the balance (2026-12-29: vicecitylabs2's 2,862). Only the fee may
    differ; any other rewrite stays unexplained. Yields (id, account, sats)."""
    for p in recs:
        v = rec_seen.get(p.get("id"))
        if not v or len(v) < 4 or v[1] >= 0 or num(p.get("amount")) >= 0 or p.get("type") not in EXTERNAL:
            continue
        back, reserved = effect_of(p) - v[1], v[4] if len(v) > 4 else 0
        if 0 < back <= reserved and num(p.get("fee")) == reserved - back:
            yield p["id"], v[0], back


def records_of(acct, since_ms):
    """The account's newest payment records created after since_ms."""
    ids = valkey("lrange", f"{acct}:payments", "0", "30").split()
    out = []
    for raw in valkey_mget_raw([f"payment:{i}" for i in ids]) if ids else []:
        if raw and raw.startswith("{"):
            p = json.loads(raw)
            if int(p.get("created") or 0) > since_ms:
                out.append(p)
    return out


def net_carry(entries, amount, horizon):
    """Signed running residual kept as [ts, amount] entries: a new amount
    nets against older entries of the opposite sign, oldest first; what is
    left over is kept, and entries older than the horizon fall away."""
    entries = [e for e in entries if e[0] > NOW - horizon]
    for e in entries:
        if not amount:
            break
        if e[1] and (e[1] > 0) != (amount > 0):
            take = min(abs(e[1]), abs(amount))
            e[1] += take if e[1] < 0 else -take
            amount += take if amount < 0 else -take
    entries = [e for e in entries if e[1]]
    if amount:
        entries.append([NOW, amount])
    return entries


def is_swept_credit(p):
    """credit-swept.ts books deposits that landed in the retired coinos-old
    wallet; their sats reached coinos3 earlier through the sweeper."""
    ref = str(p.get("ref") or p.get("hash") or "")
    if p.get("type") != "bitcoin" or not re.match(r"^[0-9a-f]{64}:\d+$", ref):
        return False
    for w in ("coinos3", "coinos2"):  # coinos2 = hot wallet until 2026-12-27
        try:
            sh(["docker", "exec", "bc", "bitcoin-cli", f"-rpcwallet={w}", "gettransaction", ref.split(":")[0]], 15)
            return False
        except Exception:
            pass
    return True


def username(uid):
    try:
        return json.loads(valkey("--raw", "get", f"user:{uid}") or "{}").get("username") or uid[:8]
    except Exception:
        return uid[:8]


def desk_money():
    prev_ms = int(S.get("ts", NOW - 300) * 1000)
    pays = payments_since(prev_ms - 1800 * 1000)   # global list = debits only; velocity dedupes by id
    bc, ln, chans = custody()
    bal, neg_b, bmap = scan_sum("balance:*")
    pend, neg_p, pmap = scan_sum("pending:*")
    liab = bal + pend
    acct = {}
    for m in (bmap, pmap):
        for k, v in m.items():
            acct[k] = acct.get(k, 0) + v
    summary.update(coinos3=bc, v2ln=ln, liabilities=liab, debits=len(pays))

    if "acct" in S and not FIRST:
        old = S["acct"]
        changed = {k for k in set(acct) | set(old) if acct.get(k, 0) != old.get(k, 0)}
        summary.update(changed=len(changed))
        # Records are matched to balance moves by id, not by which tick they
        # were created in: v2 debits first and writes or rewrites the record
        # later, retries create and delete records, and a held HTLC settles
        # hours after its debit (2026-12-10: iucrypto 935k and trucisco 501k
        # paged as lost funds). Every record counts once, in the tick its
        # account is first looked at after the record exists; whatever does
        # not cancel is carried per account and pages only if it is still
        # there LEDGER_SETTLE_S later.
        prev_ms = int(S.get("ts", NOW - 300) * 1000)
        epoch_ms = S.setdefault("rec_epoch_ms", prev_ms)   # records before this were counted the old way
        since_ms = max(epoch_ms, int((NOW - RECORD_LOOKBACK_S) * 1000))
        # External sends are remembered for 8 days, not 6 h: a Lightning
        # payment can be held that long before it fails, and its refund only
        # matches the send while the send is still remembered (2026-12-20:
        # iucrypto's 1,175,000 refunded after 11 h, taronakazumi's 868,000
        # after 24 h, both paged as credit bugs).
        rec_seen = {pid: v for pid, v in S.get("rec_seen", {}).items()
                    if v[2] > NOW - (8 * 86400 if v[1] < 0 and len(v) > 3 and v[3] > 0 else 6 * 3600)}
        # A failed send the app reverses (lib/payments.ts reverse) deletes its
        # payment record and puts the debit back on the balance: a debit seen
        # earlier whose record vanished explains its refund (2026-12-08:
        # ruslantumarkin's 200,926 refunded withdrawal flagged as a credit bug).
        debit_ids = [pid for pid, v in rec_seen.items() if v[1] < 0]
        vanished = {pid for pid, raw in zip(debit_ids, valkey_mget_raw([f"payment:{pid}" for pid in debit_ids])) if not raw} if debit_ids else set()
        # A self-deleted account (the app's "user self-deleted") takes its user record,
        # balance and payment records with it: its vanished debits are not
        # reversals, and whatever balance it left is gone by the owner's
        # choice (2026-12-13: filtersikan withdrew 121,981, deleted the
        # account, and paged as a -121,981 credit bug).
        owners = sorted({rec_seen[pid][0] for pid in vanished} | {k for k in changed | set(S.get("ledger_carry", {})) if k not in acct})
        gone = {k for k, raw in zip(owners, valkey_mget_raw([f"user:{k}" for k in owners])) if not raw} if owners else set()
        for pid in [pid for pid in vanished if rec_seen[pid][0] in gone]:
            rec_seen.pop(pid)
            vanished.discard(pid)
        carry = S.get("ledger_carry", {})
        # only sends whose fee was still a reservation when first seen can shrink
        open_ids = [pid for pid, v in rec_seen.items() if len(v) > 4 and v[4] > 0 and pid not in vanished]
        settled = [json.loads(raw) for raw in valkey_mget_raw([f"payment:{pid}" for pid in open_ids]) if raw and raw.startswith("{")] if open_ids else []
        refunds = {}
        for pid, k, back in fee_refunds(rec_seen, settled):
            refunds[k] = refunds.get(k, 0) + back
            v = rec_seen[pid]
            rec_seen[pid] = [v[0], v[1] + back, v[2], v[3] - back, 0]
        look = changed | set(refunds) | set(carry) | {rec_seen[pid][0] for pid in vanished} | {p.get("aid") or p.get("uid") for p in pays}
        look.discard(None)
        resid_total, credits, debits = 0, 0, 0
        for k in sorted(look, key=lambda k: -abs(acct.get(k, 0) - old.get(k, 0)))[:400]:
            eff = refunds.get(k, 0)
            debits -= refunds.get(k, 0)
            for p in records_of(k, since_ms):
                pid = p.get("id")
                if not pid or pid in rec_seen:
                    continue
                e = effect_of(p)
                eff += e
                a, out = num(p.get("amount")), 0
                if p.get("type") in EXTERNAL:
                    if a < 0:
                        out = -a + num(p.get("fee")) + num(p.get("tip"))
                        debits += out
                    elif not is_swept_credit(p):
                        credits += e
                rec_seen[pid] = [k, e, NOW, out, num(p.get("fee")) if out and not p.get("ref") else 0]
            for pid in [pid for pid in vanished if rec_seen.get(pid, [None])[0] == k]:
                v = rec_seen.pop(pid)
                eff -= v[1]
                # its withdrawal never left custody: take it back out of the
                # flow too, or the surplus it left would mask a real loss
                debits -= v[3] if len(v) > 3 else 0
            r = (acct.get(k, 0) - old.get(k, 0)) - eff
            if k in gone:
                if r < -LEDGER_TICK_SAT:
                    event(f"ℹ️ v2: {k[:8]} self-deleted with {fmt(-r)} sats still on it (stays in custody).")
                carry.pop(k, None)
                continue
            resid_total += r
            c = carry.get(k) or {"v": 0, "since": NOW, "paged": False}
            c["v"] += r
            if abs(c["v"]) <= LEDGER_TICK_SAT:
                c["since"], c["paged"] = NOW, False
            if c["v"] == 0 or (abs(c["v"]) <= LEDGER_TICK_SAT and NOW - c["since"] > 86400):
                carry.pop(k, None)
            else:
                carry[k] = c
        for k, c in carry.items():
            if abs(c["v"]) > LEDGER_TICK_SAT and NOW - c["since"] >= LEDGER_SETTLE_S and not c["paged"]:
                c["paged"] = True
                event(f"🚨 v2 ledger: {username(k)} ({k[:8]}) balance moved {fmt(c['v'])} sats more than its payment records explain, "
                      f"for {int((NOW - c['since']) // 60)} min now. A credit bug or a direct db write; "
                      f"freeze with `sadd blacklist {k} <username>` if it isn't legit.")
        # forget accounts that paged and then sat a day without cancelling
        S["ledger_carry"] = {k: c for k, c in carry.items() if not (c["paged"] and NOW - c["since"] > 86400)}
        S["rec_seen"] = rec_seen
        for stale in ("ledger_pending", "debit_ids"):
            S.pop(stale, None)

        day = time.strftime("%Y-%m-%d", time.gmtime())
        cum = (S.get("ledger_cum", 0) if S.get("ledger_day") == day else 0) + resid_total
        S["ledger_cum"], S["ledger_day"] = cum, day
        summary.update(ledger_resid=resid_total, ledger_day=cum, ledger_open=sum(c["v"] for c in S["ledger_carry"].values()))
        check("ledger-day", abs(cum) > LEDGER_DAY_SAT and abs(summary["ledger_open"]) > LEDGER_DAY_SAT,
              f"⚠️ v2 ledger: {fmt(summary['ledger_open'])} sats of balance change that no payment record explains is still open "
              f"({fmt(cum)} today, UTC).",
              "✅ v2 ledger: unexplained change back under the daily threshold.")

        # Custody vs flow, as a running residual: a debit booked before its
        # HTLC settles leaves a surplus that the later custody drop cancels
        # (2026-12-10 iucrypto: debited 12:47, receiver held the HTLC to 17:59).
        dcust = (bc + ln) - (S["bc"] + S["ln"])
        cresid = dcust - (credits - debits)
        S["cust_carry"] = net_carry(S.get("cust_carry", []), cresid, CUSTODY_CARRY_S)
        open_def = sum(e[1] for e in S["cust_carry"] if e[1] < 0)
        summary.update(credits=credits, wd=debits, custody_resid=cresid, custody_open=sum(e[1] for e in S["cust_carry"]))
        if cresid < 0 and open_def < -CUSTODY_DROP_SAT and not S.get("cust_paged"):
            S["cust_paged"] = True
            event(f"🚨 v2 hot custody fell {fmt(-dcust)} sats this tick (coinos3 {fmt(S['bc'])}→{fmt(bc)}, v2ln {fmt(S['ln'])}→{fmt(ln)}); "
                  f"{fmt(-open_def)} of custody loss is unexplained by user withdrawals over the last 24 h. "
                  f"Check coinos3 sends and v2ln pays/withdrawals NOW; `sudo touch /srv/v2/locks/bitcoin.locked /srv/v2/locks/lightning.locked` stops withdrawals.")
        elif open_def >= -CUSTODY_DROP_SAT:
            S["cust_paged"] = False
    S["acct"] = acct
    if neg_b or neg_p:
        check("negative", True, f"🚨 v2 ledger: {len(neg_b) + len(neg_p)} negative balance(s): "
              + ", ".join(f"{k} {fmt(v)}" for k, v in (neg_b + neg_p)[:5]))
    else:
        check("negative", False, "", "✅ v2 ledger: no negative balances.")

    if S.get("chans") is not None and chans != S["chans"]:
        gone, new = set(S["chans"]) - set(chans), set(chans) - set(S["chans"])
        event(f"ℹ️ v2ln channels changed: {'opened ' + ', '.join(sorted(new)) if new else ''}{' ' if new and gone else ''}{'closed ' + ', '.join(sorted(gone)) if gone else ''}. Fine if you did it.")
    S["chans"] = chans

    S["bc"], S["ln"] = bc, ln
    velocity(pays)


def velocity(pays):
    """Rolling 60-min window of external withdrawals, one entry per payment
    record; a record the app later deleted (failed attempt, reversed) drops
    out (2026-12-10: trucisco's retried 500k sends counted as 3.18M)."""
    win = [w for w in S.get("wd", []) if NOW - w[0] < 3600 and len(w) > 4]
    have = {w[4] for w in win}
    for p in pays:
        a = num(p.get("amount"))
        if a < 0 and p.get("type") in EXTERNAL and p.get("id") and p["id"] not in have:
            uid = p.get("aid") or p.get("uid")
            win.append([num(p.get("created")) / 1000, uid, -a, None, p["id"]])
            have.add(p["id"])
    if win:
        alive = valkey_mget_raw([f"payment:{w[4]}" for w in win])
        win = [w for w, raw in zip(win, alive) if raw]
    # remaining balance for the newest withdrawals (for the "emptied" test)
    fresh = [w for w in win if w[3] is None]
    if fresh:
        vals = valkey_mget([f"balance:{w[1]}" for w in fresh])
        for w, v in zip(fresh, vals):
            w[3] = num(v)
    S["wd"] = win
    per = {}
    for _, uid, amt, _, _ in win:
        per[uid] = per.get(uid, 0) + amt
    total = sum(per.values())
    summary.update(wd_hour=total)
    flagged = S.setdefault("wd_flagged", {})
    for uid, amt in per.items():
        if amt > USER_HOUR_SAT and NOW - flagged.get(uid, 0) > 86400:
            flagged[uid] = NOW
            try:
                name = json.loads(valkey("get", f"user:{uid}")).get("username", uid)
            except Exception:
                name = uid
            event(f"⚠️ v2: {name} withdrew {fmt(amt)} sats in the last hour. Normal for some big accounts; check it's the owner.")
    S["wd_flagged"] = {k: v for k, v in flagged.items() if NOW - v < 86400}
    check("wd-total", total > TOTAL_HOUR_SAT,
          f"🚨 v2: {fmt(total)} sats of external withdrawals in the last hour across {len(per)} accounts (threshold {fmt(TOTAL_HOUR_SAT)}).",
          "✅ v2: hourly withdrawals back to normal.")
    emptied = {uid for _, uid, amt, left, _ in win if amt >= EMPTIED_MIN_SAT and left is not None and left < amt * 0.25}
    check("wd-emptied", len(emptied) >= EMPTIED_ACCOUNTS,
          f"🚨 v2: {len(emptied)} accounts emptied by external withdrawals within an hour — the Nov 26 takeover pattern. "
          f"Look at their logins/IPs; freeze with `sadd blacklist <uid> <username>`.",
          "✅ v2: no wave of emptied accounts.")


def desk_unmatched():
    """Every coinos3 send / v2ln payment must have a v2 payment record."""
    since = S.get("tx_since", NOW - 3600)
    txs = jsh(["docker", "exec", "bc", "bitcoin-cli", "-rpcwallet=coinos3", "listtransactions", "*", "200"])
    sends = {}
    for t in txs:
        if t["category"] == "send" and t["time"] > since and t.get("confirmations", 0) >= 0:
            sends.setdefault(t["txid"], []).append(t)
    seen = set(S.get("seen_tx", []))
    for txid, outs in sends.items():
        if txid in seen:
            continue
        seen.add(txid)
        if valkey("exists", f"payment:{txid}") == "1":
            continue
        amt = sum(-o["amount"] for o in outs)
        addrs = ", ".join(sorted({o.get("address", "?") for o in outs}))[:200]
        event(f"🚨 coinos3 sent {fmt(amt * 1e8)} sats to {addrs} in {txid} and no v2 payment record matches. "
              f"If you didn't send it, stop withdrawals: `sudo touch /srv/v2/locks/bitcoin.locked`.")
    S["seen_tx"] = sorted(seen)[-500:]
    S["tx_since"] = NOW - 600

    pays = jsh(["docker", "exec", "v2ln", "lightning-cli", "listpays"], 90)["pays"]
    lp_since = S.get("lp_since", NOW - 3600)
    seen_lp = set(S.get("seen_lp", []))
    for p in pays:
        if p.get("status") != "complete" or num(p.get("created_at")) <= lp_since or p["payment_hash"] in seen_lp:
            continue
        seen_lp.add(p["payment_hash"])
        b = p.get("bolt11") or p.get("bolt12") or ""
        if b and valkey("exists", f"payment:{b}") == "1":
            continue
        if valkey("exists", f"payment:{p['payment_hash']}") == "1":
            continue
        sat = num(p.get("amount_sent_msat")) // 1000
        if sat < 1000:
            # keysend probes / tests of a few sats: only a pile of them matters
            day = time.strftime("%Y-%m-%d", time.gmtime())
            small = (S.get("um_small", 0) if S.get("um_small_day") == day else 0) + sat
            S["um_small"], S["um_small_day"] = small, day
            continue
        event(f"🚨 v2ln paid {fmt(num(p.get('amount_sent_msat')) / 1000)} sats to {p.get('destination', '?')[:20]}… "
              f"(hash {p['payment_hash'][:16]}) and no v2 payment record matches. "
              f"If you didn't pay it, stop withdrawals: `sudo touch /srv/v2/locks/lightning.locked`.")
    small = S.get("um_small", 0) if S.get("um_small_day") == time.strftime("%Y-%m-%d", time.gmtime()) else 0
    check("um-small", small > 20_000,
          f"🚨 v2ln: {fmt(small)} sats today in small payments with no v2 payment record — a drip drain?", "")
    S["seen_lp"] = sorted(seen_lp)[-2000:]
    S["lp_since"] = NOW - 900


def desk_nobal():
    active = subprocess.run(["systemctl", "is-active", "nobal"], capture_output=True, text=True).stdout.strip()
    age = NOW - os.path.getmtime("/var/log/nobal/nobal.log")
    check("nobal", active != "active" or age > 900,
          f"🚨 desk: nobal (withdrawal failsafe) is {active}, log last written {round(age / 60)} min ago. Withdrawals are unguarded.",
          "✅ desk: nobal running again.")
    locks = sorted(f[:-7] for f in os.listdir("/srv/v2/locks") if f.endswith(".locked") and f != "liquid.locked")
    check("locks:" + ",".join(locks), bool(locks),
          f"🔒 v2 withdrawals LOCKED by nobal: {', '.join(locks)}. Hot balance fell under its floor — see /var/log/nobal/nobal-failsafe.log; `sudo unlock {locks[0] if locks else ''}` once safe.",
          "", remind=True)
    for k in [k for k in S["checks"] if k.startswith("locks:") and k != "locks:" + ",".join(locks)]:
        if S["checks"][k]["bad"] and not locks:
            alerts.append("🔓 v2 withdrawals unlocked.")
        del S["checks"][k]


# ---- cs: v3 / Ark ---------------------------------------------------------------
def docker_log_since(container, minutes, tail=8000):
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(NOW - minutes * 60))
    out = subprocess.run(["docker", "logs", "-t", "--tail", str(tail), container], capture_output=True, text=True, timeout=60)
    return [l for l in (out.stdout + out.stderr).splitlines() if l[:19] >= since]


def cs_ark():
    w = jsh(["docker", "exec", "ark2-captaind", "captaind", "--config", "/etc/captaind.toml", "rpc", "wallet"])["rounds"]
    trusted = num(w["trusted_balance"])
    summary.update(ark2_rounds=trusted)
    lines = docker_log_since("ark2-captaind", 15)
    pool = [l for l in lines if "Error from VTXO pool" in l]
    check("ark2-pool", bool(pool),
          f"🚨 ark2.coinos.io vtxo pool can't refill (rounds wallet {fmt(trusted)} sats). Lightning receives into Ark fail. Top up {w['address']}",
          "✅ ark2.coinos.io vtxo pool refilling again.")
    check("ark2-rounds", trusted < ROUNDS_LOW_SAT,
          f"⚠️ ark2.coinos.io rounds wallet low: {fmt(trusted)} sats. Top up {w['address']}",
          f"✅ ark2.coinos.io rounds wallet back to {fmt(trusted)} sats.")
    risk = {}
    for l in lines:
        m = re.search(r"Hold invoice settlement failed|Refusing revocation|has exited onchain; its round output stays locked|"
                      r"flagged [a-z]+ when it (?:actually|cannot)|completed but no preimage", l)
        if m:
            risk[m.group(0)] = risk.get(m.group(0), 0) + 1
    check("ark2-risk", bool(risk), "🚨 ark2 captaind (15 min): " + "; ".join(f"{v}× {k}" for k, v in risk.items()),
          "✅ ark2 captaind quiet again.")

    # Lightning sends captaind still holds open after an hour
    sql = ("select id||','||payment_hash||','||amount_msat/1000 from lightning_payment_attempt "
           "where status in ('requested','submitted') and created_at < now() - interval '1 hour'")
    rows = [r for r in sh(["docker", "exec", "ark2-pg", "psql", "-U", "postgres", "-d", "captaind", "-Atc", sql]).split() if r]
    stuck = []
    for r in rows:
        pid, h, sat = r.split(",")
        st = jsh(["docker", "exec", "ark2-ln", "lightning-cli", "--lightning-dir=/app/lightning", "listpays", "-k", f"payment_hash={h}"])
        status = (st.get("pays") or [{}])[0].get("status", "none")
        if status != "pending":
            stuck.append(f"#{pid} {fmt(num(sat))} sats (node says {status})")
    check("ark2-lnsend", bool(stuck),
          f"🚨 ark2: Lightning send(s) 'submitted' in captaind that ark2-ln doesn't have in flight: {'; '.join(stuck)}. Check before any refund.",
          "✅ ark2: captaind and ark2-ln agree on open sends.")

    for wm in ("ark2-watchmand", "watchmand-main"):
        ls = docker_log_since(wm, 240, 3000)
        bad = [l for l in ls if re.search(r"ProgressDeadlineExceeded|ClaimDeadlineExceeded|ProgressMissingSignature", l)]
        hs = [num(m.group(1)) for l in ls for m in [re.search(r'"height":(\d+)', l)] if m and ("synced to height" in l or "SyncedToHeight" in l)]
        h = max(hs) if hs else 0
        summary[f"{wm}_height"] = h
        S.setdefault("wm", {})[wm] = h
        check(f"wm:{wm}", bool(bad) or not h,
              f"🚨 {wm}: {'deadline errors ' + str(len(bad)) + '×; ' if bad else ''}{'synced to ' + str(h) if h else 'no sync line in 4 h'}. Exits must be answered within 40–144 blocks.",
              f"✅ {wm} syncing again.")
    hs = list(S.get("wm", {}).values())
    if len(hs) == 2 and all(hs):
        check("wm-lag", max(hs) - min(hs) > WATCHMAN_LAG, f"🚨 watchtowers disagree on height: {S['wm']}.", "✅ watchtowers in step.")


def cs_migrator_names():
    cfg = json.loads(sh(["cat", "/home/adam/coinosv3-state/migrator/config.json"]))
    out = sh(["curl", "-s", "-m", "20", "-H", f"x-admin-token: {cfg['adminToken']}", "https://migrate.coinos.io/admin/summary"])
    m = json.loads(out)
    held = m.get("held") or []
    fl = num(m["float"]["spendableSat"])
    summary.update(migrator_float=fl, migrator_today=num((m.get("days") or {}).get(time.strftime("%Y-%m-%d", time.gmtime()))))
    check(f"mig-held:{len(held)}", bool(held),
          f"⏸ migrator: {len(held)} migration(s) held for release (over 1M or past 20M/day): {json.dumps(held)[:400]}",
          "", remind=True)
    for k in [k for k in S["checks"] if k.startswith("mig-held:") and k != f"mig-held:{len(held)}"]:
        del S["checks"][k]
    check("mig-float", fl < MIGRATOR_FLOAT_LOW,
          f"⚠️ migrator float on ark2 down to {fmt(fl)} sats — migrations stall when it runs out.",
          f"✅ migrator float back to {fmt(fl)} sats.")

    h = json.loads(sh(["curl", "-s", "-m", "15", "https://names.coinos.io/health"]))
    age = NOW - num(h.get("oldestPendingAt")) / 1000 if h.get("oldestPendingAt") else 0
    check("names-fwd", age > 1800,
          f"⚠️ names forwarder: {fmt(h.get('pendingSat') or 0)} sats undelivered, oldest {round(age / 60)} min.",
          "✅ names forwarder caught up.")
    # the legacy node (bcln, key stolen 12-04) answers old offers only; its
    # takings are swept to the names float every minute, so a balance that
    # stays there means the sweep is broken and the money is exposed
    lg = num((h.get("legacy") or {}).get("spendableSat"))
    check("names-legacy", lg > 100_000,
          f"⚠️ legacy node (bcln) holds {fmt(lg)} sats — the sweep to the names float isn't moving it ({(h.get('legacy') or {}).get('lastError')}).",
          "✅ legacy node swept again.")
    parked = (h.get("parked") or {}).get("count", 0)
    if parked > S.get("parked", 0):
        event(f"ℹ️ names: {parked} payment(s) parked as undeliverable ({fmt(h['parked'].get('sat', 0))} sats). Refund or write off.")
    S["parked"] = parked
    risk = {}
    for l in docker_log_since("names", 15, 5000):
        mm = re.search(r"no paid invoice of \d+ sat behind|ALERT forward velocity", l)
        if mm:
            risk[mm.group(0)] = risk.get(mm.group(0), 0) + 1
    check("names-risk", bool(risk), "🚨 names (15 min): " + "; ".join(f"{v}× {k}" for k, v in risk.items()), "✅ names quiet again.")


# ---- send -------------------------------------------------------------------
def send(msg, profile=None):
    cont, cwd, path = SENDER[HOST]
    sk = open(f"{ETC}/key").read().strip()
    if HOST == "desk":
        # the app container has no copy of the sender; drop it next to node_modules
        sh(["docker", "cp", "/usr/local/lib/coinos-guard/send.js", f"{cont}:{path}"])
    # by name only: docker reads the value from our environment, so the key is never on a command line or in an error
    os.environ["GUARD_SK"] = sk
    env = ["-e", "GUARD_SK", "-e", f"GUARD_TO={ADAM}", "-e", f"GUARD_RELAYS={RELAYS}"]
    env += ["-e", f"GUARD_PROFILE={profile}"] if profile else ["-e", f"GUARD_MSG={msg}"]
    ok = False
    for _ in range(2):
        try:
            r = sh(["docker", "exec", "-w", cwd, *env, cont, "bun", path], 60)
            log(f"dm {r.strip()}")
            ok = True
            break
        except Exception as e:
            log(f"dm failed: {str(e).replace(sk, '<key>')}")
    try:
        tok = "\0"
        tok, chat = open(f"{ETC}/telegram").read().split()
        sh(["curl", "-s", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}", "-H", "content-type: application/json",
            "-d", json.dumps({"chat_id": chat, "text": msg or ""}), f"https://api.telegram.org/bot{tok}/sendMessage"])
        ok = True
    except FileNotFoundError:
        pass
    except Exception as e:
        log(f"telegram failed: {str(e).replace(tok, '<token>')}")
    return ok


def main():
    if HOST not in SENDER:
        print(__doc__)
        sys.exit(2)
    if "--profile" in ARGS:
        send("", profile=f"coinos guard ({HOST})")
        return
    if "--test" in ARGS:
        send(f"🧪 coinos-guard on {HOST}: test alert. If you see this, alerts reach you.")
        return

    guarded("tripwires", tripwires)
    guarded("disk", disk)
    if HOST == "desk":
        guarded("nobal", desk_nobal)
        guarded("unmatched-outflow", desk_unmatched)
        guarded("money", desk_money)
    else:
        guarded("ark2", cs_ark)
        guarded("migrator+names", cs_migrator_names)
        guarded("v2-backups", cs_v2_backups)

    # daily summary at 16:00 UTC (also proves the guard is alive)
    day = time.strftime("%Y-%m-%d", time.gmtime())
    if time.gmtime().tm_hour == 16 and S.get("summary_day") != day:
        S["summary_day"] = day
        bad = [k for k, v in S["checks"].items() if v["bad"]]
        alerts.append(f"📋 coinos-guard {HOST} daily: " + ", ".join(f"{k} {fmt(v) if isinstance(v, (int, float)) else v}" for k, v in summary.items())
                      + (f". Still bad: {', '.join(bad)}" if bad else ". All checks quiet."))

    log("tick " + json.dumps(summary) + (f" alerts={len(alerts)}" if alerts else ""))
    if FIRST:
        # first run only learns the baseline; don't page about it
        log(f"baseline learned; {len(alerts)} initial alert(s) suppressed: {alerts}")
        alerts.clear()
    for a in alerts:
        log("ALERT " + a)
        if not DRY:
            send(a)
    S["ts"] = NOW
    if True:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(S, f)
        os.replace(tmp, STATE_FILE)


if __name__ == "__main__":
    main()
