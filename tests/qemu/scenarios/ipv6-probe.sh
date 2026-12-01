#!/bin/sh
# Runs in every guest of the ipv6 scenario (installed by mkdisk.sh as
# /etc/clouduler/probe.sh, started by guest-init.sh).
#
# Every guest: an exec listener on :2222 (see container-network-probe.sh) and a
# plain listener on :9000 answering "pong". They are what a container must NOT
# reach over v6 (CLDR-IN), and what n3 reaches as the positive control. Both
# bind the wildcard address, so they are v6 listeners too.
#
# n1: the default v6 route through n3, the fake internet's router. A plain
# static route, so the scenario can tell it survives clouduler enabling
# forwarding. The address itself comes from cluster.yaml's scenario `ipv6:`
# key (an eth0 alias, see lib/guest-init.sh), so it can still be tentative
# (DAD) for a second after boot, hence the retry.
#
# n3: the external host, a canary on [2001:db8:1::1]:8081 answering with the
# peer address it saw, so a container can report which source NAT66 gave it.
(
  while true; do
    nc -l -p 2222 -e /bin/sh >/dev/null 2>&1
  done
) &
(
  while true; do
    echo pong | nc -l -p 9000 >/dev/null 2>&1
  done
) &

case "$(hostname)" in
  n1)
    until ip -6 route replace default via 2001:db8:1::1 dev eth0 2>/dev/null; do sleep 1; done
    echo "ipv6-probe: default v6 route via 2001:db8:1::1 installed"
    ;;
  n3)
    cat > /tmp/canary.sh <<'CANARY'
#!/bin/sh
# Read the request first: closing with it unread would reset the connection.
while read -r line; do [ "$line" = "$(printf '\r')" ] && break; done
# busybox nc does not always export the peer address, the socket table has it.
peer=$(netstat -tn 2>/dev/null | awk '$4 ~ /:8081$/ && $6 == "ESTABLISHED" {sub(/:[0-9]+$/, "", $5); print $5; exit}')
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nsrc=%s\n' "$peer"
CANARY
    chmod +x /tmp/canary.sh
    (
      while true; do
        nc -l -s 2001:db8:1::1 -p 8081 -e /tmp/canary.sh >/dev/null 2>&1
        sleep 1
      done
    ) &
    ;;
esac
wait
