#!/bin/sh
# Runs in every guest of a scenario that only needs to run commands inside the
# guests (installed by mkdisk.sh as /etc/clouduler/probe.sh, started by
# guest-init.sh): an exec listener on :2222, see container-network-probe.sh.
while true; do
  nc -l -p 2222 -e /bin/sh >/dev/null 2>&1
done
