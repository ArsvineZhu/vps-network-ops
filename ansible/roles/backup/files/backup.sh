#!/bin/bash
set -euo pipefail
umask 077
export RESTIC_REPOSITORY_FILE="$CREDENTIALS_DIRECTORY/repository"
export RESTIC_PASSWORD_FILE="$CREDENTIALS_DIRECTORY/password"
options=()
if [[ $(<"$RESTIC_REPOSITORY_FILE") == sftp:* ]]; then
    options=(-o "sftp.args=-i $CREDENTIALS_DIRECTORY/ssh-key -o UserKnownHostsFile=$CREDENTIALS_DIRECTORY/known-hosts -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes")
fi
paths=()
while IFS= read -r path; do
    if [[ -e $path ]]; then
        paths+=("$path")
    fi
done < /etc/vps-ops/backup/paths
if ((${#paths[@]} == 0)); then exit 0; fi
"$1" "${options[@]}" backup --tag "vps-ops-node:$2" -- "${paths[@]}"
"$1" "${options[@]}" forget --tag "vps-ops-node:$2" --keep-daily 7 --keep-weekly 4 --keep-monthly 6
