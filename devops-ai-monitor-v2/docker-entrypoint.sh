#!/bin/sh
set -eu

# Named volumes may have been created by earlier root-running releases.
# Fix only the directory and SQLite files, avoiding recursive chown of the data volume.
mkdir -p /data
chown appuser:appuser /data
for path in /data/incidents.db /data/incidents.db-wal /data/incidents.db-shm; do
    if [ -e "$path" ]; then
        chown appuser:appuser "$path"
    fi
done

exec gosu appuser:appuser "$@"
