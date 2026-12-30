# v2 backups and live copies (desk → cs)

Set up 2026-12-30, after the ones from October were lost in the 12-04 rebuild.

## Encrypted backups
`v2-backup` (desk, `/usr/local/sbin`, `/etc/cron.d/v2-backup`) encrypts to the public key in `/etc/v2-backup/gpg`
and pushes to cs `/mnt/t9/v2-backup`. The SSH key on desk can only run `v2-backup-recv` on cs: it adds files and
cannot read, overwrite or delete. `v2-backup-prune` (cs, daily) drops old ones, never the newest 5 of a kind.

| kind  | what | when | kept |
|-------|------|------|------|
| keys  | v2ln + cl `hsm_secret`, `emergency.recover`, v2ln config | every 5 min if changed | 30 days |
| ln    | v2ln's sqlite database | hourly | 3 days |
| db    | valkey (balances), cl's postgres, mint, bitcoind wallets, configs, v2 code, uploads | nightly | 14 days |
| arc   | payment archive (kvrocks) | nightly | 5 days |
| relay | relay.coinos.io events | nightly | 4 days |

The **private key is not on any server**: fingerprint 4309D75743DF5354370546B7CAD6F1A436349FE0, file
`~/.coinos-v2-backup-key.asc` on Adam's laptop, plus Adam's own copy elsewhere. Without it the backups are useless.

Open one: `gpg --import key.asc; gpg -d FILE.tar.zst.gpg | zstd -dc | tar -x` (relay: a plain strfry `data.mdb`).
Not included: v2's request log `coinos-server/req`, crash dumps, node_modules, the blockchain (cs has `bc-standby`).

## Live copies on cs (`/mnt/t9/v2-standby`, compose project `v2standby`)
- `db-standby` follows `db` (valkey, balances); `pgcl-standby` follows `pgcl` (cl's database, slot `pgcl_cs`, at most 20 GB of WAL held on desk).
- Path: cs → wg1 → desk `10.77.0.1:16379/15432` (`/srv/repl-proxy`, nginx) → database. Logins `csrepl` / `replicator` can replicate only.
- v2ln uses sqlite, which has no live copy: hourly `ln` backups only.

The guard on cs messages Adam when a backup is late or a copy stops following.

## Taking over on cs (by hand, only when desk is really gone)
1. **Make sure desk cannot come back**: unplug it, or stop everything there. Two copies of one Lightning node running, or two
   databases taking payments, loses money.
2. Balances: `docker exec db-standby valkey-cli replicaof no one`, remove the `replicaof` line from `conf/valkey.conf`, turn on appendonly.
3. `cl`: `docker exec pgcl-standby psql -U lightning -d lightning -c 'select pg_promote()'`, then start cl against it with `hsm_secret` from `keys`.
   The copy is asynchronous (seconds behind). If desk died mid-payment, a stale state is possible: see 4.
4. **v2ln: do not simply start an hourly `ln` copy.** An old channel state can make the other side take the whole channel.
   Take the database off desk's disk if it is readable. Otherwise recover with `hsm_secret` + `emergency.recover`
   (`recoverchannel` / `emergencyrecover`): channels close and the funds come back on-chain. Use the `ln` copy for reading only.
5. Unpack `db` (configs, code, mint) and `arc`, start v2's compose, then move the cloudflared tunnel and the crons.

The takeover has not been rehearsed since the rebuild.
