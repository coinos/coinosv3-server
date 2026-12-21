#!/usr/bin/env python3
# Every place coinos holds money on cs, in sats, written to
# /var/lib/holdings/cs.json for desk's nobal to show beside v2's own wallets.
# Root cron, every 2 min. A source that fails reads null (not 0) so the
# reader can carry its last good value instead of showing a phantom drop.
import json, os, subprocess, time, urllib.request

OUT = "/var/lib/holdings/cs.json"


def sh(*cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True).stdout


def cln(container):
    d = json.loads(sh("docker", "exec", container, "lightning-cli", "--lightning-dir=/app/lightning", "listfunds"))
    chan = sum(c["our_amount_msat"] for c in d["channels"] if c["state"] in ("CHANNELD_NORMAL", "CHANNELD_AWAITING_SPLICE")) // 1000
    # closing channels whose to_us is in no wallet yet: a close still being
    # negotiated, or a unilateral one waiting out its delay. A broadcast mutual
    # close (CLOSINGD_COMPLETE) already pays a wallet (ours, or the rounds
    # wallet when closed with destination=), so it would count twice.
    closing = sum(c["our_amount_msat"] for c in d["channels"]
                  if c["state"] in ("CHANNELD_SHUTTING_DOWN", "CLOSINGD_SIGEXCHANGE", "AWAITING_UNILATERAL", "FUNDING_SPEND_SEEN")) // 1000
    wallet = sum(o["amount_msat"] for o in d["outputs"] if o["status"] != "spent") // 1000
    return chan, wallet, closing


def captaind_wallet(container):
    d = json.loads(sh("docker", "exec", container, "captaind", "--config", "/etc/captaind.toml", "rpc", "wallet"))
    return int(round(float(str(d["rounds"]["total_balance"]).split()[0])))


def psql(container, q):
    return sh("docker", "exec", container, "psql", "-U", "postgres", "-d", "captaind", "-At", "-c", q).strip()


def http_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


out, errors = {"ts": int(time.time())}, {}


def take(keys, fn):
    try:
        vals = fn()
        vals = vals if isinstance(vals, tuple) else (vals,)
        for k, v in zip(keys, vals):
            out[k] = int(v)
    except Exception as e:
        for k in keys:
            out[k] = None
        errors["/".join(keys)] = str(e)[:200]


# ark2-ln: the Ark server's Lightning node (LN receives into Ark land here)
take(("ark2ln_chan", "ark2ln_wallet", "ark2ln_closing"), lambda: cln("ark2-ln"))
# bcln: the registrar/boltz Lightning node
take(("bcln_chan", "bcln_wallet", "bcln_closing"), lambda: cln("bcln"))
# ark2 rounds wallet (funds rounds and the vtxo pool) and the pool's unspent coins
take(("ark2_rounds",), lambda: captaind_wallet("ark2-captaind"))
take(("ark2_pool",), lambda: psql("ark2-pg", "select coalesce(sum(amount),0) from vtxo_pool where spent_at is null"))
# the retired ark.coinos.io server's rounds wallet
take(("old_rounds",), lambda: captaind_wallet("captaind-main"))
# names registrar float (Ark wallet that pays forwards)
take(("names_float",), lambda: http_json("http://127.0.0.1:8798/health")["floatSat"])


def migrator():
    cfg = json.load(open("/home/adam/coinosv3-state/migrator/config.json"))
    s = http_json(f"http://127.0.0.1:{cfg.get('port', 8802)}/admin/summary", {"x-admin-token": cfg["adminToken"]})
    f, d = s["float"], s["deposits"]
    return (f["spendableSat"] + f.get("pendingSat", 0) + f.get("boardingSat", 0),
            d["spendableSat"] + d.get("pendingSat", 0) + d.get("expiredSat", 0))


# migrator float on ark2, and the coins migrated users left with it on the old server
take(("mig_float", "mig_deposits"), migrator)

out["errors"] = errors
os.makedirs(os.path.dirname(OUT), exist_ok=True)
tmp = OUT + ".tmp"
with open(tmp, "w") as fh:
    json.dump(out, fh)
os.chmod(tmp, 0o644)
os.replace(tmp, OUT)
