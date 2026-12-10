#!/usr/bin/env bash
# Runs in the VM (by tests/vm/crash-durability.sh): inserts 1, 2, 3, ... one transaction each, and prints
# each id after PostgreSQL acknowledged its commit. The printed stream is the client's record of
# acknowledged commits; it is read on the host, so it survives the VM's power cut.
C=${1:?container}; DB=${2:-crash}; START=${3:-1}
i=$((START - 1))
while :; do i=$((i + 1)); printf 'insert into acks(id) values (%d);\n\\echo %d\n' "$i" "$i"; done \
  | docker exec -i "$C" psql -U postgres -d "$DB" -qAtX -v ON_ERROR_STOP=1
