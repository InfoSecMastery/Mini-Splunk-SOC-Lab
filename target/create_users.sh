#!/bin/bash
# Create the lab's "real" users so the sim (and you) can log in as different people.
# Passwords are deliberately simple/guessable — this is an isolated lab target.
set -e

# user:password
users=(
  "admin:Admin123"
  "jdoe:Password1"
  "asmith:Spring2024"
  "mwilson:Hunter2024"
  "banalyst:Analyst24"
  "svcbackup:Backup2024"
)

for up in "${users[@]}"; do
  u="${up%%:*}"
  p="${up#*:}"
  useradd -m -s /bin/bash "$u"
  echo "${u}:${p}" | chpasswd
  home="/home/${u}"
  # seed a few benign files so "open some files / read a doc" behaviour has targets
  cat > "${home}/notes.txt" <<EOF
${u}'s notes — remember to rotate credentials quarterly.
EOF
  cat > "${home}/quarterly-report.txt" <<EOF
Quarterly figures (draft). Do not share outside the team.
EOF
  mkdir -p "${home}/docs"
  echo "draft document owned by ${u}" > "${home}/docs/draft.md"
  chown -R "${u}:${u}" "${home}"
done

# give root a password too (PermitRootLogin yes)
echo "root:Toor123" | chpasswd

echo "[*] created ${#users[@]} users + root"
