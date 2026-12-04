# SOC Home Lab — Splunk SIEM + Linux target (Docker)

Three containers for the "build a SIEM and catch an attack" video — everything runs from one
`docker compose up`, no external machine needed:

| Service | What it is |
|---|---|
| **splunk** | Splunk (Free) SIEM — web UI on `http://localhost:8000` |
| **target** | Ubuntu + OpenSSH, several real users, auth logging on (`target-01`, `10.10.0.10`) |
| **sim** | Generates realistic **benign** user traffic against the target (see below) |

The target writes `/var/log` into a shared `targetlogs` volume; Splunk mounts it read-only and tails
`auth.log` through the bundled `soc_monitor` app, so SSH logins show up in `index=main` automatically.

The **sim** container is the day-to-day "normal" noise floor — real SSH sessions from many different
users and source IPs — so that when you run the brute force, it stands out. The brute force is a
separate on-demand script (`docker exec soc-sim python /opt/bruteforce.py`); the sim is only benign.

> ⚠️ **Educational / awareness use only.** Isolated lab. Only attack machines you own or are
> explicitly authorized to test.

---

## Prerequisites
- Docker Desktop running
- ~3 GB disk for the Splunk image, ~2 GB RAM free

## Run it
```bash
cd siem-lab
cp .env.example .env        # then edit SPLUNK_PASSWORD (8+ chars)
docker compose up -d --build
```
Splunk takes ~1–2 min on first boot. Then open **http://localhost:8000** — log in as `admin` /
your `SPLUNK_PASSWORD`.

Search to confirm logs are flowing:
```spl
index=main sourcetype=linux_secure
```

## The target's users
Simple, guessable passwords on purpose (isolated lab target):

| User | Password | | User | Password |
|---|---|---|---|---|
| admin | Admin123 | | mwilson | Hunter2024 |
| jdoe | Password1 | | banalyst | Analyst24 |
| asmith | Spring2024 | | svcbackup | Backup2024 |
| root | Toor123 | | | |

## The benign-traffic sim (`sim/`)

Runs automatically. It makes **real** SSH sessions to the target (so sshd writes genuine
`auth.log` lines — `Accepted password`, `session opened`, the odd `Failed password`, invalid users)
with these dimensions varied per session:

- **Source IP** — the sim shares a bridge subnet with the target (`labnet`, `10.10.0.0/16`) and adds
  a pool of IP **aliases** to its own interface (`ip addr add`, needs `cap_add: NET_ADMIN`), then
  binds each connection to a different one with `ssh -b <src_ip>`. Because sim↔target talk directly
  over the bridge (not via the published port), **there's no NAT** and sshd records the real
  per-session IP. Each user "lives" at 1–2 stable IPs; a few roaming IPs drive the random failures.
- **Source port** — natural ephemeral ports, different every time.
- **Timing** — random gaps between sessions (`SIM_MIN_DELAY`..`SIM_MAX_DELAY`, default 4–18s).
- **Behaviour** — ~60% normal session (logs in, runs a few benign commands, logs out), ~25%
  fat-finger-then-success, ~15% a few failed attempts that give up.

Tune via env in `docker-compose.yml` (`SIM_MIN_DELAY`, `SIM_MAX_DELAY`). Watch it live:
```bash
docker logs -f soc-sim
```
Turn it off (e.g. to record a clean brute force): `docker compose stop sim`.

> **Why not user-agent / MAC?** Those are HTTP (user-agent) and layer-2/DHCP (MAC) fields — they do
> not exist in SSH `auth.log`. The identity fields that *do* (source IP, source port, user, result,
> time) are what the sim varies. To get user-agents/MACs we'd add a web or DHCP service to the target.

## Connect manually (optional)
The target's SSH is published on host port **2222**:
```bash
ssh jdoe@<docker-host-ip> -p 2222          # a real login (Accepted password)
ssh admin@<docker-host-ip> -p 2222         # wrong password -> Failed password
```
`<docker-host-ip>` = the machine running Docker (`localhost` works from that host). Every attempt
writes a line to the target's `auth.log`, which Splunk ingests within seconds. Note: connections via
the published `:2222` arrive **from the Docker gateway (`172.18.0.1`)** because of NAT — that's why
the sim bypasses the published port and talks to the target directly over `labnet` instead.

---

## Two things to know before the sim script (next step)

1. **Source IP through Docker's NAT.** When Kali hits the published `2222`, Docker NAT usually
   rewrites the client address, so `auth.log` may show the Docker gateway IP instead of Kali's real
   one — and the behaviour sim wants *many different* source IPs. We'll solve this when we design the
   sim (options: have the sim write log lines with chosen IPs, use a macvlan network so the target
   sees real client IPs, or run the sim against the container's own network). Detection keys on the
   **IP string inside the log line**, so whatever we make sshd record is what the rule counts.

2. **user-agent / MAC address aren't in SSH `auth.log`.** Those are HTTP (user-agent) and
   DHCP/L2 (MAC) fields. SSH auth records **source IP + username + result + timestamp**. If you want
   per-identity user-agents/MACs, we'd add a small **web service** to the target (HTTP access logs)
   or DHCP-style logs. We'll decide that when scoping the sim.

---

## Run the brute force (the attack to catch)

The benign `sim` is the noise floor; this is the loud attack. It floods `Failed password` from a
**single** source IP (`10.10.66.66`) and ends in one `Accepted password` (the breach):
```bash
docker exec soc-sim python /opt/bruteforce.py            # brute forces admin
docker exec soc-sim python /opt/bruteforce.py jdoe       # a different user
```
~46 attempts (≈2 min). For a clean recording, `docker compose stop sim` first so only the attack IP
shows a high count.

## The detection alert

Lives in the **Search & Reporting** app ([`splunk/search_app/savedsearches.conf`](splunk/search_app/savedsearches.conf),
mounted into `search/local/`), loaded on startup, runs **every minute**. It extracts **username and source IP**
from each failed login and reports the **earliest/latest attempt** times, then alerts per offending IP:
```spl
index=main sourcetype=linux_secure "Failed password"
| rex "Failed password for (?:invalid user )?(?<username>\S+) from (?<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
| stats count as failed_logins values(username) as username earliest(_time) as earliest_attempt latest(_time) as latest_attempt by src_ip
| where failed_logins > 10
| fieldformat earliest_attempt=strftime(earliest_attempt,"%F %T")
| fieldformat latest_attempt=strftime(latest_attempt,"%F %T")
```
Any source IP with **more than 10 failed logins in 5 minutes** triggers it; each one lands in
**Activity → Triggered Alerts** in Splunk Web. Verified result after a run:

| src_ip | failed_logins | username | earliest_attempt | latest_attempt |
|---|---|---|---|---|
| `10.10.66.77` | **45** | admin | 2026-11-15 21:20:… | 2026-11-15 21:21:… |

Adjust the threshold/window by editing `splunk/search_app/savedsearches.conf` (`where failed_logins > N`,
`dispatch.earliest_time`) then `docker compose restart splunk`.

## Troubleshooting — why `auth.log` can stay empty

The pipeline is: **sshd → syslog → rsyslog → `/var/log/auth.log` → shared volume → Splunk monitor**.
Two subtle breaks (both fixed in the image, documented here):

1. **`sshd -D -e` sends logs to stderr, not syslog.** With `-e`, auth events show up only in
   `docker logs soc-target` and never reach rsyslog/`auth.log`. The entrypoint runs `sshd -D` (no `-e`).
2. **rsyslog drops privileges to the `syslog` user and then can't write the file.** On the empty
   shared volume, `auth.log` is created `root:root 0644`, so the `syslog` user gets
   `open error: Permission denied` and silently drops every event. The Dockerfile disables rsyslog's
   `$PrivDropToUser/$PrivDropToGroup` so it runs as root, while `$FileCreateMode 0644` keeps the file
   readable by Splunk's uid.

Debug each hop:
```bash
# does rsyslog write at all?  (should print RSYSLOG OK)
docker exec soc-target bash -lc 'logger -p authpriv.info HOP; sleep 1; grep -q HOP /var/log/auth.log && echo RSYSLOG OK || echo BROKEN'
# does a real SSH attempt append a line?  (watch while you attack)
docker exec soc-target tail -f /var/log/auth.log
# can Splunk read the file?  (must be world-readable -rw-r--r--)
docker exec soc-splunk ls -l /targetlogs/auth.log
```
Note: connections via the published `:2222` arrive **from the Docker gateway `172.18.0.1`** (NAT),
so `auth.log` shows that one IP — the per-identity source IPs are the sim script's job.

## Reset
```bash
docker compose down            # stop; keeps indexed data
docker compose down -v         # stop and wipe Splunk data + logs
```
