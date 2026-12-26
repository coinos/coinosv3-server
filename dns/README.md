# BIP-353 DNS (Knot)

`₿name@coinos.io` resolves through a DNSSEC-signed TXT record at
`name.user._bitcoin-payment.coinos.io`. Cloudflare caps a zone at 3,500 records
(Pro), and one record per name had coinos.io at 3,038 on 2026-11-16, so the
per-name records live on our own Knot DNS instead:

```
Cloudflare (coinos.io zone, DNSSEC)
  dns1.coinos.io                          A   51.79.52.200   (DNS only)
  user._bitcoin-payment.coinos.io         NS  dns1.coinos.io + DS (the zone's KSK)
  user._bitcoin-payment.staging.coinos.io NS  dns1.coinos.io + DS
Cloudflare (paff.club zone, DNSSEC; DS for paff.club at Namecheap)
  user._bitcoin-payment.paff.club         NS  dns1.coinos.io + DS
        │
ovh2  knot-bip353   public secondary, answers the internet (secondary.conf)
        │  NOTIFY / AXFR+IXFR over WireGuard, TSIG key `xfr`
cs    dns           hidden primary, signs the zones (primary.conf, compose `dns`)
        │  RFC 2136 UPDATE over the compose network, TSIG key `names-update`
cs    names         the registrar (names/dns-update.js), domains with `knot` in its config
```

## cs (primary)

- State: `$STATE/dns/keys.conf` (TSIG keys `names-update` and `xfr`, `key:` list) and
  `$STATE/dns/storage/` (zone files, journal, DNSSEC keys — back it up; losing
  the KSK means a new DS in Cloudflare).
- The compose service publishes port 53 on cs's WireGuard address only
  (`DNS_XFR_ADDR=10.66.0.3` in the state `.env`).
- `docker exec dns knotc zone-status`, `docker exec dns kdig @127.0.0.1 TXT adam.user._bitcoin-payment.coinos.io`.
- DS for Cloudflare: `docker exec dns keymgr user._bitcoin-payment.coinos.io ds` (the SHA-256 line).
- The KSK never rolls by itself (`ksk-lifetime: 0`); ZSKs roll every 90 days
  without anyone's help.

## names config

```json
"coinos.io": { "zoneId": "…", "knot": { "zone": "user._bitcoin-payment.coinos.io", "server": "dns", "port": 53,
  "key": { "name": "names-update", "secret": "<base64 from keys.conf>" } } }
```

One-shot moves (`names/dns-migrate.js`, inside the names container):
`backfill` (every name → Knot), `check` (Knot matches the database),
`cf-cleanup` (delete the per-name TXT records from Cloudflare).

## ovh2 (public secondary)

Installed by hand (ovh2 has no deploy hook):

```
apt install knot knot-dnsutils
/etc/knot/knot.conf   = dns/secondary.conf
/etc/knot/keys.conf   = the `xfr` key only (0640 root:knot)
/etc/nftables.conf    udp and tcp 53 open in `inet hostfw` input
```

A config change there: copy the file over, `knotc conf-check`, `systemctl reload knot`.

Rebuilt 2026-12-26 with new TSIG and DNSSEC keys (the old ones were on the
host breached on 2026-12-04), so the DS records in Cloudflare changed too.
`home.paff.club` moved to PAFF's own servers (ns1.paff.club).
