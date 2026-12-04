#!/usr/bin/env python3
"""
Benign-user traffic generator for the SOC lab.

Runs inside Docker (no Kali needed). It makes *real* SSH sessions to the target so
sshd writes genuine auth.log entries: accepted logins, session open/close, the odd
failed password, invalid users, etc. Every session is bound to a different source IP
(an alias we add on our own interface, in the same bridge subnet as the target — so
there's no NAT and sshd records the real per-session IP), with natural random source
ports and randomized timing.

NOTE: user-agent / MAC address are HTTP / layer-2 concepts and do not exist in SSH
auth.log. The identity dimensions that DO live in auth.log — source IP, source port,
username, result, timestamp — are what we vary here.
"""
import os, random, socket, subprocess, time

TARGET      = os.environ.get("TARGET_HOST", "10.10.0.10")
IFACE       = os.environ.get("SIM_IFACE", "eth0")
SUBNET_PFX  = os.environ.get("SIM_SUBNET_PREFIX", "10.10")      # a /16 we draw IPs from
MIN_DELAY   = float(os.environ.get("SIM_MIN_DELAY", "4"))
MAX_DELAY   = float(os.environ.get("SIM_MAX_DELAY", "18"))

# must match target/create_users.sh
USERS = {
    "admin": "Admin123", "jdoe": "Password1", "asmith": "Spring2024",
    "mwilson": "Hunter2024", "banalyst": "Analyst24", "svcbackup": "Backup2024",
}
WRONG_PWS = ["123456", "password", "letmein", "qwerty", "root", "changeme",
             "summer2024", "Passw0rd", "welcome1", "admin123"]
BOGUS_USERS = ["root", "oracle", "test", "ubuntu", "postgres", "git", "pi", "ftpuser"]
BENIGN_CMDS = ["whoami", "id", "pwd", "ls -la", "cat notes.txt", "cat quarterly-report.txt",
               "ls docs", "uptime", "df -h", "free -m", "hostname", "head -n 5 /etc/passwd",
               "last -n 3", "cat docs/draft.md", "env | head"]

SSH_OPTS = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=6", "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1"]


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def add_alias(ip):
    # add a source IP to our interface; harmless if it already exists
    run(["ip", "addr", "add", f"{ip}/16", "dev", IFACE])


def rand_ip(used):
    while True:
        ip = f"{SUBNET_PFX}.{random.randint(1, 254)}.{random.randint(2, 254)}"
        if ip in used:
            continue
        if ip in (TARGET, f"{SUBNET_PFX}.0.1"):   # skip target + gateway
            continue
        return ip


def ssh_attempt(src, user, pw, remote=None):
    cmd = ["sshpass", "-p", pw, "ssh", "-b", src, *SSH_OPTS, f"{user}@{TARGET}",
           remote or "true"]
    return run(cmd)


def target_up():
    try:
        socket.create_connection((TARGET, 22), 2).close()
        return True
    except OSError:
        return False


def main():
    # Build stable identities: each real user "lives" at 1-2 source IPs, plus a few
    # roaming IPs used for random failures. All aliases added up front.
    used = set()
    identities = []          # (user, ip) for successful/typo logins
    for u in USERS:
        for _ in range(random.randint(1, 2)):
            ip = rand_ip(used); used.add(ip); add_alias(ip); identities.append((u, ip))
    roaming = []
    for _ in range(8):
        ip = rand_ip(used); used.add(ip); add_alias(ip); roaming.append(ip)

    print(f"[sim] {len(identities)} user identities + {len(roaming)} roaming IPs on {IFACE}")

    print(f"[sim] waiting for target sshd at {TARGET}:22 ...")
    while not target_up():
        time.sleep(2)
    print("[sim] target is up — generating traffic")

    while True:
        roll = random.random()
        if roll < 0.60:
            # a normal, successful session that does some benign work
            user, ip = random.choice(identities)
            n = random.randint(2, 5)
            cmds = "; ".join(random.sample(BENIGN_CMDS, n))
            ssh_attempt(ip, user, USERS[user], cmds)
            print(f"[ok]   {user:9} from {ip:15} ran {n} cmds")
        elif roll < 0.85:
            # fat-fingered the password once or twice, then gets in
            user, ip = random.choice(identities)
            for _ in range(random.randint(1, 2)):
                ssh_attempt(ip, user, random.choice(WRONG_PWS))
            ssh_attempt(ip, user, USERS[user], random.choice(BENIGN_CMDS))
            print(f"[typo] {user:9} from {ip:15} failed then logged in")
        else:
            # a few failed attempts (wrong user or wrong pw) that give up — noise
            ip = random.choice(roaming + [i for _, i in identities])
            user = random.choice(list(USERS) + BOGUS_USERS)
            for _ in range(random.randint(1, 3)):
                ssh_attempt(ip, user, random.choice(WRONG_PWS))
            print(f"[fail] {user:9} from {ip:15} gave up")

        time.sleep(random.uniform(MIN_DELAY, MAX_DELAY))


if __name__ == "__main__":
    main()
