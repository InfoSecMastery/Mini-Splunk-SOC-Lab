#!/bin/bash
# Start rsyslog (so sshd auth events land in /var/log/auth.log) then sshd.
set -e

rm -f /var/run/rsyslogd.pid

# ensure the files exist and are readable by Splunk over the shared volume
touch /var/log/auth.log /var/log/syslog
chmod 0644 /var/log/auth.log /var/log/syslog

# host keys (generated on first boot if missing)
ssh-keygen -A >/dev/null 2>&1 || true

rsyslogd
echo "[*] rsyslog started"

# NOTE: no -e flag. -e sends sshd logs to stderr instead of syslog, which would
# bypass rsyslog and leave /var/log/auth.log empty. Logging via syslog (authpriv)
# is what lets rsyslog write auth.log, which Splunk then tails.
echo "[*] target-01 up — sshd listening on 22 (host 2222). Users: admin jdoe asmith mwilson banalyst svcbackup root"
exec /usr/sbin/sshd -D
