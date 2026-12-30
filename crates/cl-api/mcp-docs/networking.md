# Container overlay networking

`cl-net` builds the container overlay on top of the cluster network
(see `docs/config.md` / `examples/cluster.yaml`). One
overlay per cluster, one VXLAN segment per stack network, one Linux bridge
per segment, docker containers attached to that bridge.

## The cluster network

`cluster.network: NAME`, next to `cluster.name`, names the one `private`,
unmanaged network that carries cluster traffic: raft/rpc, drive sync, the VXLAN
underlay, image relay, the NFS export subnet, the proxy's trust of node IPs, and
the container DNS zone (its `domain`). It is required, has a subnet, and cannot
be `managed`. Every node needs an IP on it, bare or as
`{ip, open_ports, open_all}` (never empty), and node IPs must be unique there.
Otherwise it is an ordinary private network: `open_ports`/`open_all` gate
placement the same way, and a container network may route a range inside its
subnet under the same rule. Changing `cluster.network` on a running cluster is
refused while any node is unreachable, or if any node cannot reach another on the
new network (checked before anything is saved; `config reload` refuses it).

```yaml
cluster:
  name: homelab
  network: cluster
networks:
  cluster:
    type: private
    subnet: 192.168.1.0/24
```

## Trust model

Cluster traffic on the cluster network is not encrypted by the overlay, on the
assumption that the operator already trusts that network: a
private LAN, a WireGuard/Tailscale mesh, a datacenter backplane. The overlay
inherits that assumption. **Nothing in this crate encrypts or authenticates
overlay traffic.** Anyone with access to the cluster network can read or
spoof container-to-container packets. Don't put the cluster network over
anything you don't already trust; if you need encryption, put it under the
cluster network (a WireGuard mesh, for example), not on top of the overlay.

## Why point to point FDB instead of multicast

Kernel VXLAN normally floods unknown-destination traffic to a multicast
group. Multicast routing is frequently unavailable between cloud hosts,
across a WireGuard mesh, or through a NAT boundary, so clouduler never
relies on it. Instead, each VXLAN device's forwarding database (FDB) is
populated with one static entry per peer node, using the all-zero wildcard
MAC (`00:00:00:00:00:00`) as the destination — the same trick `bridge fdb
append 00:00:00:00:00:00 dst <peer> dev vxlan0` uses on the command line.
With the wildcard MAC and no multicast group, any packet with an unknown
destination MAC gets flooded to every peer's entry, which reproduces
multicast's head-end replication behaviour without needing multicast. The
cluster's peer set is already known from the config, so building this table
is just "every other node's address on the cluster network."

Static FDB also means `learning` is turned off on every VXLAN device: the
kernel never adds entries on its own from observed traffic, so the FDB is
always exactly what the reconcile loop put there, and reconciling it is a
pure diff, not "trust whatever's there."

## Interface naming

Every stack network gets two interfaces:

- a bridge, named `clbr-<network>`
- a VXLAN device, named `clvx-<network>`, enslaved to the bridge

Linux interface names are capped at 15 usable characters (`IFNAMSIZ - 1`).
A short network name fits directly (`clbr-gitlab`). A longer one is
truncated and a 4 hex character suffix, derived from an FNV-1a hash of the
full name, is appended so two names that truncate to the same prefix don't
collide (`clbr-` + 6 chars of the name + 4 hash chars = 15). The scheme is
deterministic: every node computes the same interface names for the same
network name without coordinating.

## The anycast gateway

Every node's bridge for a network holds the same gateway address (`.1`) and
the same MAC (`cl_net::vxlan::gateway_mac`, derived from the bridge name), so
a container's gateway is always its own node, whichever node answers its ARP.
Because all those bridges share one flooded segment, each VXLAN device also
gets a `tc` egress filter (`clsact` + `flower src_mac <gateway mac> action
drop`) that keeps frames the host itself sends on the bridge from leaving the
node. Without it, every other node's bridge sees its own MAC arriving on the
tunnel and the kernel logs `received packet on clvx-... with own address as
source address` for each one. Container frames carry their own MACs and pass.

## Reaching a container on another node from a host

The anycast gateway has a cost: a node's host cannot open a connection to a
container on another node over the overlay. The host's packets leave with the
shared gateway address as their source, the container answers that address,
and its own node's bridge takes the answer and resets it (the `tc` filter
above keeps the host's frames off the tunnel in the first place). So every
connection the host itself makes to a container - the reverse proxy's
requests and health probes, the `x-clouduler.expose` forwarders - goes
through the node that runs the container instead (`cl-net::relay`):

- each node listens on its address on the cluster network at its `rpc_port` + 2 (7375 with
  the default 7373), next to the drive transport at + 1;
- a node dialing a container another node runs (per replicated placement,
  refreshed every five seconds) connects there, both sides prove they hold
  the cluster key with the same handshake as the raft and drive channels
  (label `relay`), and it names the container address and port;
- the owning node dials the container locally, where the gateway is the
  right one, and splices the two connections together. UDP travels as
  length-prefixed datagrams over the same kind of stream.

A container on the dialing node itself is dialed directly, as is anything
outside the overlay. The listener only dials addresses in the overlay pool,
and only directly, never onward through another relay, so two nodes briefly
disagreeing about where a container runs costs one failed connection, never
a loop. Containers cannot reach the relay port: `CLDR-IN` drops it like
every other host port they are not given. Every node must run a build with
the relay for a cross-node backend to be reachable, and the port must be
open between nodes on the cluster network.

## Single-node overlays

A public network's per-node address is optional (a node just omits the
`network.<name>` entry to not implement it), so the scheduler never places a
service needing it anywhere but a node that declares one
(`NodeState::implements_network`). When at most one node in the whole
cluster declares a given public network, that network's fallback overlay
(see "Replication: who allocates" below for when a stack gets one) can never
have a second replica land anywhere else, so nothing will ever need to reach
it over a VXLAN tunnel.

`overlay::is_single_node_network` detects this and `ensure_network` skips
building the VXLAN device and FDB for it entirely — just the bridge, docker
network and address, same as any other overlay otherwise. This also means it
needs no address on the cluster network at all: previously a
node hosting only such a network but no address there (or one not
actually bound to a local interface) failed with "no interface holds the
internal address ...", loudly and every reconcile tick, for a tunnel that
was never going to carry any traffic.

## VNI derivation

The VXLAN Network Identifier (VNI) is a 24 bit space. It is derived
deterministically from the network name with the same FNV-1a hash used for
interface naming, taken modulo 2^24, with VNI 0 (reserved by convention)
treated as a collision. Every node computes the same VNI for the same
network name independently — no coordination or allocation round trip
needed.

Collisions are detected, not resolved. `cl_net::vxlan::allocate_vni` can
perturb the hash (`<name>#1`, `<name>#2`, ...) past a set of taken VNIs, but
that only works if every node passes the *same* set, and nothing replicates
one: the overlay loop derives each VNI from the name alone. Renumbering a
running network is not an option either, since it would cut its tunnel. So the
overlay loop instead checks every network's plain VNI against the other
allocated networks (`vni_collides`) and refuses to bring up the one whose name
sorts later, with an error naming both. Two stacks on one VNI would otherwise
be a single flooded layer 2 segment. Every node sorts the same way, so they all
pick the same loser; rename its stack or network to clear it. With 2^24 VNIs
and a handful of stack networks this should never happen in practice.

A VXLAN device that already exists with a different VNI, local address or
underlay link than the config now implies (a renumbered node, a changed VNI) is
deleted and recreated on the next pass, since the kernel cannot change those in
place.

## Name-derived egress and nat allocations

An `egress`, `wireguard` or `nat` network's bridge subnet is a `/24` whose
third octet is a hash of the network's name (`10.245.x.0/24` for egress and
wireguard, `10.246.x.0/24` for nat), and an egress or wireguard network's
policy routing table is `5000 + hash % 1000`. These are derived so every node
agrees without coordinating, but two names can collide and would then silently
share a subnet or a routing table. Cluster config validation refuses such a
config with an error naming both networks; rename one. The allocation is not
changed to avoid collisions, because that would renumber networks that already
exist. Host interface names in a node's `network` map are validated as real
interface names (letters, digits, `_`, `.`, `-`; at most 15 bytes).

## IPv6 on egress, wireguard and nat bridges

The overlay is IPv4 only. The node-local bridges of `egress`, `wireguard` and
`nat` networks also carry IPv6, automatically, as a ULA /64 plus NAT66 applied
by clouduler itself (docker only NATs the IPv4 side).

* Ranges: `fd63:6c64:7200::/48` (`cl_firewall::egress::CONTAINER_V6_POOL`).
  `cl_net::egress::egress_subnet_v6` gives `fd63:6c64:7200:f5NN::/64` and
  `nat_subnet_v6` gives `...:f6NN::/64`, with `NN` the same octet as the IPv4
  subnet; the gateway is `::1`. Nothing is shared between nodes (NAT66 runs per
  node, there is no v6 overlay), so every node derives the same addresses.
  Container IPv6 addresses come from docker IPAM and are not pinned.
* `NetworkSpec.subnet_v6`/`gateway_v6` make `ensure_network` and
  `ensure_nat_network` create the docker network with `enable_ipv6` and a second
  IPAM config. An existing network without the v6 config counts as drift and is
  recreated (containers disconnected and reconnected with their pinned IPv4
  addresses, a brief blip). `set_default_route` also installs
  `ip -6 route replace default via <gw6>` in the container namespace.
* Plans: `IptablesPlan` has a `Family` (V4 or V6); `apply_plan` runs
  `iptables-restore` or `ip6tables-restore` accordingly, and the stale chain
  sweeps cover both families. v6 builders reuse the v4 chain names:
  `egress_iptables_plan_v6` (MASQUERADE of the ULA out of the interface plus the
  `CLDR-FWD-<bridge>` kill-switch ending in `-i bridge -j DROP`), `nat66_plan`
  (MASQUERADE `! -o bridge` plus a forward accept), `container_input_plan_v6`
  (the `CLDR-IN` twin) and `wireguard_ingress_iptables_plan_v6`.
* v6 is wanted on a node that implements any egress or wireguard network, or
  when the cluster has any nat network, and only if `ip6tables` exists.
* Kill-switch: an egress network gets `ip -6 rule add iif <bridge> lookup N
  priority 5100` and `default via <gw> dev <iface> table N` only when the
  interface has an IPv6 default route with a gateway (a bare device route does
  not count); a wireguard network gets `default dev <iface> table N` only when
  the config has an IPv6 `Address` (`WireguardConfig.addresses` takes several,
  comma-separated or repeated; `address_v4()`/`address_v6()` return the first
  of each family). Either way the v6 kill-switch plan is applied; with no route
  it is only the bridge-wide drop (after replies), so IPv6 never bypasses a
  v4-only VPN. A nat bridge has no kill-switch of its own: with no host IPv6
  default route its traffic simply fails fast.
* Chain names: egress and wireguard bridges reuse `CLDR-NAT-<bridge>` and
  `CLDR-FWD-<bridge>` (in the ip6tables tables); a nat network uses
  `CLDR-NAT-v6-<bridge>` and `CLDR-FWD-v6-<bridge>` (`nat66_chain`,
  `nat66_fwd_chain`), named after its docker bridge.
* `CLDR-IN` (v6): a source in `CONTAINER_V6_POOL` may reach the host only for
  replies and neighbour/router solicitation and neighbour advertisement.
  Containers still use IPv4 for DNS and the proxy, so no host listener on
  `[::]` is reachable from a container. It is installed whenever `ip6tables`
  exists, before any bridge has v6. `PeerPolicies::check` in cl-proxy
  additionally denies a v6 peer inside the pool (defence in depth; it only runs
  when some stack policy exists and the route has a network); other v6 peers are
  external clients and unrestricted.
* Host sysctls (every reconcile pass while v6 is wanted, idempotent):
  `accept_ra=2` first on every real uplink that has `accept_ra=1` (not `lo`,
  `all`, `default`, bridges, veths, docker or clouduler bridges or tunnels:
  a container's router advertisement must not install a host route), because
  enabling forwarding otherwise makes the kernel ignore router advertisements
  and a SLAAC host loses its default route; then
  `net.ipv6.conf.all.forwarding=1`; `disable_ipv6=0` on each egress and
  wireguard bridge (docker handles its own nat bridge).
* No `ip6tables` binary (`ip6tables_available()`, checked once): clouduler warns
  once and never enables v6 on bridges, failing closed.

## Container networks

A `container` network (`type: container` plus a `container:` block: `stack`,
`service`, `hosts`, `open_ports`, `proxy`) sends
traffic for the network's own `subnet` through a router container that the
operator runs as an ordinary single-replica service. The routed range is the
network's `subnet`;
`0.0.0.0/0` is allowed, IPv4 only. A `domain` is optional: it qualifies the
proxy hostnames the client DNS answers for the router side. Every node implements the network, so no node declares an
address for it (use `hosts` to route a node's own traffic).

* Segment: one cluster-wide L2 network per container network (bridge plus VXLAN
  on every node, docker name `CTN_<net>`, addresses from `10.244.0.0/16`).
  Every node's bridge holds the same anycast `.1`; each node also has a veth
  `clch-<net>` with its own `/32` and MAC so the router can reach one node.
  Clients and the router are isolated from each other on the segment
  (`CLDR-CTNL2-<bridge>`).
* Clients (services that list the network) get a pinned address and
  `ip route replace <subnet> via <router>` (`default via` for `0.0.0.0/0`) in
  their namespace. With no router address yet the route is `prohibit`: clients
  fail closed. The router's address is not part of a client's identity.
* The router (named by `stack`/`service`) is attached automatically, with
  interface name `ctn0` (docker 28+), `ip_forward=1` and routes to each node's
  allowed-network addresses (`/32 via` that node's segment address, source
  kept; a node's public IPv4 on a public network) and to allowed subnets via
  its local node (masqueraded). The router
  stack must not list the network, and must also be on a nat or egress network
  for its own internet. The router image forwards and NATs itself.
* Listed hosts get `ip rule` pairs (`lookup main suppress_prefixlength <plen>`,
  then a table with `<subnet> via <router> dev clch-<net>`), so more specific
  routes win. Installed only while the router runs: hosts fail open. Stacks on
  an allowed network get the same pair with `from <overlay subnet>`. Priorities:
  5200 (`from <router>`) and 5201 (`iif <router bridge>`) go to main; network
  of rank `r` uses 5300+2r (suppress) and 5301+2r (lookup). Rank is prefix
  length descending, `0.0.0.0/0` last, ties by name. Two networks deriving the
  same mark or routing table are a validation error.
* Return path: new connections from the router get a connmark; `ip rule
  fwmark` (priority 5050) sends their replies to the router over the segment.
  Connections that arrived another way are unmarked and use the main table.
* Chains: `CLDR-CTN-<net>` (INPUT, before `CLDR-IN`), `CLDR-CTNF-<net>`
  (DOCKER-USER), `CLDR-CTNN-<net>` (nat PREROUTING, DNAT of open ports whose
  `target_port` differs and 80/443 with `proxy: true`), `CLDR-CTNP-<net>`
  (nat POSTROUTING masquerade), `CLDR-CTNM-<net>`/`CLDR-CTNR-<net>` (mangle).
* Proxy gating: with `proxy: true` a router connection to 80/443 is DNATed to
  the node's own segment address; `gate_by_network` treats a connection whose
  local address is a segment address of a container network that is, or has
  in its `access`, the route's network (`reaches`) as a client of it. A route on the container
  network itself admits only those connections (else 403).
* Status: `GET /api/networks/NAME/status` returns `{router: {stack, service,
  instance, node, ip, running, state: missing|down|up}, nodes: {NODE: ip}}`;
  problems `container_router_missing` and `container_router_down`, alert
  events `network.container_router_missing` / `network.container_router_down`.
* Placement prefers the node that runs most of the router's clients (soft:
  never overrides eligibility, pins or `last_resort`).

## Network access

`networks.<n>.access: [..]` (private and container networks only;
targets private, public or container; no self, duplicates or unknown
names, see `validate_access`) says which networks `n` may reach.
`ClusterConfig::reaches(a, b)` is `a == b || b is public || b in access(a)`.
An absent `access` means no host firewall for that source and, at layer 7, the
same as `[]`.

Users: the proxy gate (`allowed_subnets`, `local_clients`), client DNS
(`views_for`, `answers_for`: unreachable names are `REFUSED`), container
networks (the router side's reach) and the host firewall in
`cl-net::netaccess` / `cl_daemon::netaccess`, reconciled every 10 seconds:

* `CLDR-NET` (filter `INPUT`, before `CLDR-IN`): from a restricted source
  subnet to this node's own address on a denied network, DROP.
* `CLDR-NETF` (filter, into `DOCKER-USER` else `FORWARD`, at the top): from the
  source subnet to the denied subnet, DROP.

Both chains only RETURN or DROP (never ACCEPT), and start with
`ESTABLISHED,RELATED` RETURN; `CLDR-NET` also returns `lo` and `web.port`.
IPv4 private subnets only; a pair with overlapping subnets is skipped
with a warning; container-network targets are not handled; an empty plan
removes both chains. The settings graph (`ui/src/views/config/NetworkGraph.tsx`)
edits the lists.

## Managed private networks

`networks.<n>.managed: true` on a `private` network with an IPv4 subnet (/16 to /29, host bits clear, no overlap with any other network subnet or with `10.244.0.0/16`, `10.245.0.0/16`, `10.246.0.0/16`) makes clouduler build the network. Validation in `cl_config::validate` (`validate_managed_network`).

* One cluster-wide VXLAN overlay per managed network (not per stack), internal key `@NET` (`cl_net::managed_key`) for ipam, VNI and device names, docker network `MNG_NET`. It exists only on nodes that list the network under `nodes.N.network.NET`, with or without an address: listing it makes the node implement it, so only those nodes build the overlay, run its services and carry its firewall. Peers are those nodes' addresses on the cluster network; MTU is the underlay's minus 50. Built by `cl_daemon::overlay` (`ensure_managed`), never swept as a stack orphan, torn down when a node stops implementing it or the network goes away.
* Gateway: first host address, same IP and MAC on every node, like the stack overlays. Containers use it as their resolver when their primary network is this one. Containers on other nodes cannot reach a node address (the anycast MAC), so they use the gateway or other containers' addresses.
* Node address: each implementing node holds its own address on the network on a node port: a veth (`cl_net::managed::port_veth_name`, peer enslaved to the bridge) with a unique MAC (`node_port_mac`, `0x0a` + FNV of key/node, never the anycast `0x02` gateway MAC the tunnel filter drops), `arp_ignore=1`/`arp_announce=2`/loose rp_filter, and a `/32` route per other node address via it (`reconcile_peer_routes`). The bridge itself carries only the gateway. This is the entry point for clients outside the overlay. An explicit value (`nodes.N.network.NET: 192.168.32.254`) must be inside the subnet, not the network, broadcast or gateway address, and unique on the network. An empty value (`NET:` or `NET: null`, the default) gets an automatic address from the top of the subnet downward, by a stable hash of the node name, skipping the gateway, explicit addresses and other nodes (`ClusterConfig::node_address_on`, `managed_node_addresses`). A node that lists the network needs an IPv4 address on the cluster network (the VXLAN underlay), or the config is refused.
* Container pool: the subnet minus network, broadcast, gateway and every node address (`ClusterConfig::managed_reserved`). The leader allocates in raft under the `@NET` key and releases on instance removal. A container never gets a node address.
* Not a stack overlay: `StackFile::overlay_network` skips managed networks. Each service that lists one gets an extra post-create attachment (a `ContainerAttachment`, like container networks), next to the stack overlay and one egress, wireguard or nat network. With no non-managed overlay candidate the alphabetically first managed network is the primary (`StackFile::primary_network`) and its gateway the resolver. Placement: the node must list the network (`does not implement network NET`). Internal DNS answers `SERVICE.STACK` and bare names on a managed network too, with the address on a network the asker shares (primary first), else the target's primary address.
* `networks.NET.open_ports` (managed only): list of `{port, protocol, target_port, stack, service}`. Each port is opened on the node address of the node that holds that service's container, and only there (`cl_daemon::managed::open_ports`, a userspace forwarder from `cl_net::expose`). With several replicas on that node the lowest instance is used. No duplicate port/protocol, no port 0. Not allowed on a non-managed network.
* `networks.NET.proxy: true` (managed only): the reverse proxy serves 80/443 for the network's hostnames on any node, relaying to the node that runs the container, and DNS is published for the network. Not allowed on a non-managed network.
* Masquerade is off: the internet needs a nat, egress or wireguard network.

DNS: a stack route hostname on a managed network is published (Cloudflare, TTL 60) as the address of the node that **owns** the container, one A record per node holding a healthy container (`proxy::desired_dns_hosts`, `proxy::healthy_nodes`: wanted running and `container_status.running`), never a container address; no healthy container, no record. `dns_publish` does not apply to them. The client DNS server (`client_dns::managed_answers`) answers the same node addresses to clients whose network reaches the managed network and nothing else: DNS never names an entry node (the data plane forwards instead, see below). With `proxy: false` the proxy serves none of the network's hostnames (`routes_for`). Static routes and redirects cannot be published on a managed network: the API refuses them (`cannot be published on it`), so use a stack route or another network. `web.network` and `proxy.auth.networks` may be managed (validation); the portal and dashboard hostnames then name the nodes holding an address there, and only the client DNS server resolves them.

Access is by routing. Clouduler advertises nothing: clients route the whole subnet via any implementing node (for example `tailscale up --advertise-routes=SUBNET` on every implementing node, approved, which also gives HA; or a static LAN route). Clouduler only decides what a packet that arrives may do. `cl_daemon::managed` runs a firewall loop every 5 s that applies `cl_net::managed`, with two chains:

* `CLDR-MNG-IN` (filter, first in `INPUT`): for each node address (`-d ADDR/32`): RETURN from the managed bridge and `lo`, RETURN established/related, then for each source subnet that may reach the network (`ClusterConfig::reaches`: a cluster private or container network with no `access` list, or one that names the network) RETURN ICMP echo-request and each open port and protocol (plus 80/443 with `proxy: true`). From another node's address (`-s PEER/32 -i PORT`): only ICMP echo and the open ports, else DROP; other traffic via the port (containers) RETURNs. Everything else to that address is DROPped, including sources in no cluster network, such as the public internet or an unlisted LAN. The host's own traffic and the managed bridge's are left to other chains.
* `CLDR-MNG` (filter, first in `DOCKER-USER`, else `FORWARD`): for `-d SUBNET ! -i BRIDGE`: RETURN established/related (replies to what a container opened), DROP the rest. Nothing is routed into the subnet from outside its bridge, except the forwarding case: for each peer node address `ADDR/32`, ACCEPT `-s SOURCE -d ADDR/32 -o PORT` for ICMP echo and each open port from every source subnet that may reach the network, and `-s ADDR/32 -i PORT` established/related. `CLDR-MNG-SNAT` (nat `POSTROUTING`, first): `! -s SUBNET -d SUBNET -o PORT -j SNAT --to-source NODE_ADDR`, so replies return to the entry node's MAC. Container addresses are never forwarded. `CLDR-ALLOW` and `CLDR-NETF` are hooked ahead of it, so a stack's `allowed` list is checked first and a restricted stack only reaches managed destinations its list names.

Apart from that forwarding ACCEPT (the node port is not docker's, so the `FORWARD` policy would drop it) the chains never ACCEPT: a sub-chain ACCEPT would skip the later chains, so allowed traffic RETURNs and the rest still apply. Managed subnets are also CLDR-IN container sources (DNS to the gateway allowed) and are excluded from the proxy's internal peer subnets, since outside clients arrive from the gateway. Peers are recomputed from live config every 10 s (overlay pass), routes and firewall every 5 s; both also use raft placement.
The direction is the existing one: `networks.SRC.access: [media]` says SRC may reach `media`; an absent list reaches everything. `container` networks count as sources through their routed range.

Config updates (`managed_network_conflict` in `routes/config.rs`) are refused when a new or moved managed subnet overlaps an allocated or pinned stack overlay subnet, when `managed` or the subnet changes while a deployed stack lists the network, when a node drops its entry on the network while it runs instances attached to it, or when a node takes an address an instance holds. Renaming a managed network is live: the overlay is rebuilt under the new key and the `@old` allocations move to `@new`, so containers are recreated with the same addresses. `Docker::ensure_managed_network` recreates `MNG_NET` when its subnet, gateway or reserved addresses drift, only with nothing attached (else it logs). The UI adds a managed network to a node with the **Automatic address** box ticked, so the node gets an address without one being filled in.

## Host firewall

All rules are installed with `iptables -w` (`ip6tables -w` for the v6 twins), re-checked every reconcile tick (so
they survive a docker restart), and chain contents are replaced with one atomic
`iptables-restore --noflush`, never flush-then-append.

* `CLDR-IN`, jumped to from the top of `INPUT`: containers (any source in
  `10.244.0.0/16`, `10.245.0.0/16`, `10.246.0.0/16`) may reach established
  replies, DNS on the overlay gateways, the reverse proxy's http/https ports,
  clouduler's own `x-clouduler.expose` ports and ICMP echo. Every other packet
  from those pools to the host is dropped, the raft, drive and container
  relay listeners included. Docker `-p` published ports are
  unaffected: they are DNAT-ed in `PREROUTING` and forwarded, never input.
* `CLDR-IN` also exists in `ip6tables`: sources in `fd63:6c64:7200::/48` get
  only replies and neighbour/router solicitation and neighbour advertisement.
* `CLDR-OVL-SNAT` (nat, `POSTROUTING`): the overlay pool is masqueraded only
  for TCP to the proxy ports of the *other* nodes' addresses on the cluster network.
* `CLDR-FWD-<bridge>` (kill-switch) and `CLDR-NAT-<bridge>` per egress bridge.
  The kill-switch is jumped to from the top of `DOCKER-USER` (or of `FORWARD`
  when docker has none), ahead of docker's own accept rules. Between two
  containers of one bridge (`-i bridge -o bridge`) it accepts only the container
  ports that services on that network `expose` on this node: docker answers a
  container's `hostname` for every container sharing the bridge, so a sibling
  has to be able to reach what it resolves. A bridge whose
  interface has no default route is locked down with a plain drop. The v6
  twin of both chains (NAT66 and kill-switch) lives in `ip6tables`; a nat
  network has `CLDR-NAT-v6-<bridge>` and `CLDR-FWD-v6-<bridge>` there.
* `CLDR-WGIN-<iface>` per wireguard tunnel: opened ports (ingress rules and the
  interface's `open_ports`) are accepted on their original destination port,
  everything else new from the tunnel is dropped, in both `INPUT` and
  `DOCKER-USER`. A v6 twin in `ip6tables` does the same, with the DNAT going to
  the node's IPv6 tunnel address (a tunnel without one gets the default deny and
  the port accepts, but no DNAT).

When an egress, nat or wireguard network is removed (or this node stops
implementing it), the next tick removes its docker network, chains and their
jumps, ip rule and routing table, bridge and, for wireguard, the tunnel link.
Only objects with clouduler's own names are touched, and a wireguard link is
removed only if clouduler created it (it stamps `ifalias`
`clouduler:wireguard`). A network whose docker network still has containers
attached keeps its bridge and kill-switch until they are gone.

## Per-stack restrictions

A stack that declares `allowed` on its overlay network (`docs/stacks.md`,
"Restricting what a stack can reach") has its containers held in by the host
firewall. This is `cl_firewall::restrict`; `crates/cl-daemon/src/restrict.rs` derives
the inputs from replicated state, so every node computes the same rules. Per
packet the kernel evaluates a short rule list and clouduler does nothing. When
no stack uses the feature the chains below do not exist.

* `CLDR-ALLOW` (filter, first in `DOCKER-USER`): for each restricted subnet,
  replies (`ESTABLISHED,RELATED`), the stack's own subnets and each resolved
  `host:port` grant `RETURN` to the normal rules; everything else from that
  subnet is dropped. It never `ACCEPT`s, so docker's rules and the egress
  kill-switch still apply behind it.
* `CLDR-IN` gets, ahead of its pool-wide rules, a block per restricted subnet:
  DNS, the proxy ports and ICMP echo are accepted and everything else is
  dropped. A grant reopens a host port only if clouduler already publishes it
  (`x-clouduler.expose`); a stack file cannot open a host port `CLDR-IN` keeps
  closed.
* `CLDR-ALLOW-NAT` (nat, first in `PREROUTING`): proxy traffic (tcp, http and
  https ports) from a restricted subnet to another node's address on the cluster network is
  redirected to this node's own proxy. The proxy tells stacks apart by the
  caller's source address, and `CLDR-OVL-SNAT` would otherwise replace it with
  the node's. A grant naming a node's proxy port is redirected too, otherwise
  the proxy could no longer apply the stack's host list.

A `host:port` entry can only narrow what routing and `CLDR-IN` already carry:
overlay containers have no route to the internet, and to a node's own ports
only the ones listed above are reachable. Reaching the outside takes a `nat`,
`egress` or `wireguard` network, which has its own kind of list, below.
Rules are only ever replaced from state that was read successfully: with no
cluster config replicated yet, an unreadable address book or a stack file that
does not parse, the previous rules stay in place instead of the stacks being
treated as unrestricted. Names in `host:port` entries are resolved on their own
task, so a slow resolver delays the grants and not the rest of the reconcile.
Hostname entries are enforced by the proxy, see "Per-stack host lists" in
`docs/proxy.md`.

### Wan lists

An `allowed` list on an `egress`, `wireguard` or `nat` network (`docs/stacks.md`,
"Restricting the outside") filters what leaves through that network's bridge.
That bridge is shared by every stack on it, so `cl_daemon::wan` tells stacks
apart by the address each of their containers holds on it, read from docker
once a second (`docker network inspect`, joined to the `clouduler.stack` label).

* The rules go in `CLDR-ALLOW`, with the overlay restrictions
  (`forward_plan_with_wan`). For each container address: replies `RETURN`,
  each grant `RETURN`s, everything else is dropped. `RETURN`, so the bridge's
  kill-switch behind it still decides the way out. Addresses of containers with
  no list are not mentioned and untouched.
* Literal entries are grants from the start. A name or wildcard becomes a grant
  when the cluster resolver forwards an answer for it to one of the stack's
  containers (identified by its overlay address): `InternalDns` wraps its
  upstream forwarder in an `AnswerObserver`, which records the answer's A and
  AAAA addresses and waits, up to two seconds, for the egress loop to write the rules
  before the answer is released. The egress loop wakes on a change instead of
  waiting for its 10 second tick.
* Grants lapse after the record's TTL or five minutes, whichever is longer.
  Lookups are per node, so each node learns only what its own containers asked.
* Only answers that come from the upstream forwarder are observed. Hostnames of
  routes on a `public` network are answered by the resolver's own override
  records (`proxy_overrides`, the node's proxy address on the cluster
  network) before the forwarder is reached, so they never produce a wan grant.
  They are governed by the `public` list through the proxy instead, even for a
  stack that is not attached to `public` (it only needs an overlay network, so
  the proxy can identify it); such a stack can run on a node with no public
  address and still reach them. Their
  non-proxy ports are not covered by the override: a `host:port` firewall
  entry is resolved by the node's own resolver, which returns the public
  address.
* A `host:port` entry (on any of the stack's lists) whose name is the
  `hostname:` of another service that publishes that port with
  `x-clouduler.expose` is handled specially: the container's `/etc/hosts` maps
  the name to its node's gateway address on the stack bridge (as for
  `host.docker.internal`), so the connection lands on this node's expose
  forwarder, which relays it to wherever the service runs and adds the PROXY
  header when the `expose` entry sets `proxy_protocol`. Without this, docker's
  resolver answers a service's `hostname` with its address on a shared bridge.
  The firewall opens exactly that port towards the gateway for a restricted
  stack, even when the entry sits on a `wan` list. Takes effect when the
  stack's containers are next created.

## MTU

VXLAN encapsulates each frame inside outer IP + UDP + VXLAN + inner Ethernet
headers. The overlay MTU is the underlay link's MTU minus that overhead:

- **50 bytes** over an IPv4 underlay (20 outer IP + 8 outer UDP + 8 VXLAN + 14 inner Ethernet)
- **70 bytes** over an IPv6 underlay (40 outer IP, everything else the same)

Both the bridge and the VXLAN device are set to this MTU. Getting this wrong
is a classic silent failure: packets under the overlay MTU work fine, ARP
and small requests succeed, and then anything that needs a full-size frame
(large HTTP responses, bulk transfer) just stalls with no ICMP and no reset,
because the underlay silently drops or fragments-and-drops what the overlay
told the guest kernel was a valid frame size. Always compute the overlay MTU
from the underlay's actual MTU, never assume 1500.

## IPAM

`cl-net::ipam::Allocations` is pure, replicated state: no netlink, no IO,
fully unit tested and serde round-trippable so it can travel through raft.

- Stack networks are carved out of a configurable overlay pool, `/24` by
  default, itself defaulting to `10.244.0.0/16`. A network's subnet is
  chosen by walking the pool's `/24`s in order and skipping any that
  overlap a subnet another stack network already claimed, or a subnet a
  declared cluster network (any private one) already uses — the overlay
  can never shadow cluster traffic.
- Within a network's subnet, `.1` is reserved for the bridge's gateway
  address; every other address is available to instances.
- Allocating an address for an instance that already has one returns the
  same address (idempotent), so a restart or a reconcile replay never
  reassigns addresses out from under a running container.
- Releasing an address returns it to a cooldown queue rather than the
  available pool directly. A fresh, never-used address is always preferred
  over a cooled-down one, so a container that restarts quickly is unlikely
  to land on an address some peer's ARP cache or conntrack table still
  associates with the previous instance. Only once every fresh address is
  exhausted does allocation fall back to the oldest released address.

## Replication: who allocates

`Allocations` is the payload of one replicated value, `ClusterState.overlay`,
held as opaque json so the address book can change shape without every node
having to agree on it byte for byte the way a state machine command does.

The leader is the only node that writes it. On every pass of the overlay loop
(`clouduler::overlay`) it gives each stack network a subnet, each instance on
that network an address, and returns the addresses of instances that no longer
have an assignment; if anything changed it submits the whole book back through
`Request::SetOverlayAllocations`. Every node, leader or not, then reads it:

- the overlay loop, to know which subnet and gateway to build the bridge with;
- the scheduler, to pin the container's address at create time rather than
  letting docker pick one;
- internal DNS, published ports and the reverse proxy, to name containers
  running on other nodes.

That last group is why addresses are allocated centrally at all. A node has no
way to ask another node what address its containers ended up with, so an
address docker chose locally could never be published cluster wide.

A container is not started until its address exists. The scheduler skips an
instance whose network has no allocation yet and picks it up on the next pass,
which costs a few seconds on a first deploy and avoids a container coming up on
an address nothing else in the cluster knows about.

## DNS

`cl-net::dns::InternalDns` runs a `hickory-server` resolver on the bridge's
gateway address, handed to containers as their DNS server. Names available
inside the overlay:

- `<service>.<stack>` — every running instance of that service, as multiple
  A records. An ordinary resolver doing ordinary round robin over multiple
  answers reaches a live replica either way.
- `tasks.<service>.<stack>` — the same set, under the name people already
  know from Docker Swarm.
- `<node>` — a node's address on the cluster network, so a container can
  reach a node directly (for example, to talk to a drive's sync endpoint)
  without knowing the cluster topology.
- the hostname of any proxy route published on a `public` network — answered
  with this node's own address on the cluster network, where its reverse
  proxy listens, instead of the node's public address. That address is
  usually the router's, and a container cannot reach it from the node it
  runs on (nor reliably from another), so a service that fetches a URL the
  cluster itself serves (an OIDC discovery document, say) would fail
  depending on where it was scheduled. The proxy relays to wherever the
  backend runs, so the answer is the same service the outside world sees.
  Only A records are served for these names, so clients do not try IPv6.
  Containers of a stack that attaches a `nat` network are not given this
  override: they resolve those names upstream, like any outside client.
  Routes on `private` networks are not rewritten (they are gated
  by caller subnet, which the resolver cannot see), and nothing is rewritten
  unless the proxy is on its standard 80/443 ports.
- anything else is forwarded to the host's configured upstream resolvers
  (read from `/etc/resolv.conf`), so ordinary internet names still resolve.
  A name under the cluster domain that the zone has no records for gets
  NXDOMAIN and is never forwarded: a host resolver (tailscale split DNS)
  may send the domain straight back to the cluster, and the loop times out.

The zone is hot-swappable: placement changes rebuild the record set and
swap it into the running server without a restart or dropping in-flight
queries, so a service that moves to another node picks up its new address
on the next lookup rather than after a TTL expires or a resolver restart.

### How containers reach it

The daemon binds the resolver on port 53 of every overlay network's gateway
address, which is an address on this node's own bridge and so belongs to
clouduler alone; port 53 on the node's real addresses is left for whatever the
operator runs there. Each container is created with that gateway as its
resolver and two search domains: its own stack under the zone first (e.g.
`web.int.example.com` for a container in the `web` stack), then the bare zone.
That ordering means a bare service name — `headscale`, say, written into a
config file before it ever ran under clouduler — resolves to the sibling
service in the same stack (`headscale.headscale.int.example.com`) without the
file needing to spell out `service.stack`; a fully qualified `service.stack`
name (for reaching a sibling in *another* stack) still resolves too, via the
bare-zone entry, exactly as before.

It is also created with `ndots:2`. Docker's own resolver hands a container
`ndots:0`, which treats any name containing a dot as absolute and skips the
search list: `web.blog` then comes back NXDOMAIN from upstream while
`web.blog.int.example.com` resolves perfectly well. Two is the smallest value
that sends a `service.stack` name through the search list, and it leaves
ordinary two-dot internet names resolving directly.

The zone itself is the cluster network's `domain` when it declares one, so a
name means the same thing inside a container and outside it. With no domain
declared the zone is `cluster.local`, which only resolves inside the cluster.

Records are rebuilt from replicated state every five seconds, matching the
record TTL, and are built the same way on every node: a node answers for
containers it is not running as readily as for its own.

## Non-HTTP published ports

`x-clouduler.expose` (the motivating case is publishing gitlab's ssh on port
22) is not proxied at the HTTP layer, since it isn't HTTP. Instead the
published port is bound on **every** node (`0.0.0.0`, plus an IPv6-only `[::]`
listener on a node with a public `ipv6`, started and stopped as that address
appears or goes), and `cl-net::expose` forwards
accepted connections to whichever node currently runs the owning instance:
straight to the container when it runs on this node, through the owning
node's relay otherwise (see "Reaching a container on another node from a
host"):

- TCP: a straightforward `tokio::io::copy_bidirectional` splice between the
  accepted connection and a connection dialed to the current backend.
- UDP: a per-client-address session, each with its own socket connected to
  the backend, forwarding datagrams in both directions until the session
  goes idle.

Forwarding in userspace means the backend sees the connection coming from
**its node's address on the container bridge**, not the client's. That is
inherent to a relay: it terminates one connection and opens another. For a
service that keys anything on the client address it is worse than a cosmetic
problem — every client is indistinguishable, so a per-IP rate limit or
fail2ban ends up acting on the relay, and one abusive client locks out all of
them. `proxy_protocol: true` on the `expose` entry fixes it for backends that
speak PROXY protocol v2; see docs/stacks.md for the ordering it requires.

Routing is driven by a table the reconciler updates as placement changes.
Forwarders don't resolve the backend once and forget it: each connection or
session watches its route for the rest of its life, so if the instance
moves to another node while a connection is open, the connection is closed
immediately rather than left hanging against a backend that's no longer
being served — the client sees a clean disconnect, not a stall.

A service with several replicas is forwarded to one of them, the lowest
instance index, rather than balanced across them. There is no request boundary
in a raw TCP or UDP stream to spread work over, and picking by index means
every node forwards to the same replica, so a client that reconnects through a
different node does not land somewhere else for no reason.

A published port that no running instance backs stays bound and refuses
connections rather than disappearing, so a redeploy shows up as a connection
refused rather than as the port belonging to nobody.

## Egress networks

Every other network kind (`private`, `public`) is about how a
container is *reached*. An `egress` network is about how one *leaves*: a
service attached to it gets its outbound traffic forced out a named host
interface, and nowhere else, instead of the node's normal route.

Unlike most of this daemon's other subsystems, which only see a config
change once restarted (`watch_cluster_config`, `crates/cl-daemon/src/daemon.rs`,
literally logs "restart the daemon to apply it" when it writes a changed
config to disk), the egress reconcile loop re-reads the config from raft
every tick (`RECONCILE_INTERVAL`, currently 10s). Add a new `egress`
network, point a node at an interface for it, or attach a service to it, and
the bridge, kill-switch and docker network come up on the next tick — no
restart needed. A node still has to be restarted to notice most *other*
kinds of config change (a new drive, a new `public` network address, and so
on); this loop is the one exception.

```yaml
networks:
  vpn:
    type: egress

nodes:
  n1:
    network:
      vpn: wg0   # bare string: a host interface name, not an address
```

A node's address on an egress network is a host interface name
(`NodeAddress::Interface`), not an IP or a domain — the third form
`nodes.<name>.network` can take, alongside a bare IP on a subnetted network
and an address block on a public one. Only a node with such an address
**implements** the network; a service naming it in a stack file's
`networks:` is automatically restricted to those nodes by the scheduler
(`NodeState::implements_egress_network`, checked in `cl_sched::place`
exactly like a drive requirement), and can also be pinned there explicitly
with `x-clouduler.node`.

**Clouduler does not manage the interface.** `wg0` above is expected to
already exist and be up — brought up by `wg-quick`, Tailscale, or whatever
the operator uses, entirely outside clouduler, matching the trust-model note
above about running a VPN mesh underneath the cluster rather than clouduler
implementing one. All clouduler needs is the interface's name.

A service may attach to one normal network and one egress network at once
(`networks: [home, vpn]`): the overlay network stays the container's
primary (create-time) attachment exactly as it would without an egress
network, so nothing about DNS, the reverse proxy or its fixed address
changes. The egress network is attached second, after creation
(`Docker::connect_network`).

Docker only ever gives the *primary* attachment the default route, and a
network connected afterward never gets it — not even with the container's
own `NET_ADMIN`, since routing changes from inside the container would
depend on how the workload's image is built. So `Docker::set_default_route`
does it from the host instead: find the container's PID, and inside its own
network namespace (`nsenter -t <pid> -n`, needing only the daemon's own
privileges, not a capability grant on the workload) replace the default
route with the egress network's gateway. This is deliberately not docker's
newer `GwPriority` endpoint field (a way to mark a secondary attachment as
the default-route winner) — that field is silently ignored by older
daemons, so it cannot be relied on, where explicitly replacing the route
works on any docker version.

### The bridge and the kill-switch

Unlike the overlay, an egress network is node-local: it is never a VXLAN
segment spanning nodes, so it needs no cluster-wide subnet allocation. Each
node implementing it derives its own `/24` deterministically from the
network's name (`cl_net::egress::egress_subnet`) and builds a plain Linux
bridge for it (`clex-<network>`, `cl_net::egress::ensure_egress_bridge`) —
no VXLAN device, since nothing here needs to reach another node.

The only route out of that bridge is enforced with iptables, applied fresh
every reconcile pass (`cl_net::egress::apply_egress_iptables`):

- a `MASQUERADE` rule NATs the bridge's subnet out the named interface,
  and only that interface;
- a `FORWARD` rule accepts traffic from the bridge specifically when it's
  leaving via that interface (plus the matching return-traffic rule);
- a final `FORWARD` rule drops everything else from the bridge.

That order is the kill-switch: if the interface goes down, is renamed, or
was never brought up, there is no rule that accepts the bridge's traffic out
anything else, so it is dropped rather than silently falling back to the
node's normal WAN. Nothing has to notice the interface is down and react —
the ruleset simply never had another way out.

### Routes published on a network the service is a member of

A service attached to both the cluster network and an egress network keeps
reaching every route the proxy publishes on that network, whichever
stack the route belongs to. The internal DNS zone answers such a hostname
(e.g. `omniroute.home.liteapp.fr`) with the nodes' addresses on the cluster
network, and those are not on the stack overlay. With the default route moved
to the egress bridge they would follow it and hit the final `DROP` of the
kill-switch.

So for a service that lists the cluster network in `networks:`, the daemon
adds a `/32` route per node address on the cluster network via the overlay gateway inside
the container's network namespace (`Docker::pin_routes`, applied right after
`set_default_route` and re-applied idempotently every reconcile pass for
containers already running). The more specific route wins; every other
destination is still under the kill-switch. A service that is *not* a member
of the cluster network gets no such route.

Reaching a node *other than the local one* also needs a source NAT, because
overlay networks are created with docker's own masquerade off and the
underlay drops a packet that still carries an overlay source address. Every
node therefore keeps a `CLDR-OVL-SNAT` chain in `nat/POSTROUTING`
(`cl_firewall::egress::overlay_snat_plan`, applied by the egress reconcile loop)
that masquerades only the overlay pool towards the *other* nodes' addresses
on the cluster network, so the remote proxy sees this node's address there and the
network gate lets it through. This applies to every overlay container, not
just ones with an egress network: before it, a container could only reach a
published route when DNS happened to answer with its own node.

### Optional fallback interface

An egress-kind node address can name a second interface plus a
`health_check_ip`:

```yaml
nodes:
  n1:
    network:
      vpn:
        interface: wg0
        fallback:
          interface: end0
          health_check_ip: 1.1.1.1
```

Every reconcile tick (`crates/cl-daemon/src/egress.rs::effective_interface`),
clouduler sends a single ICMP echo to `health_check_ip` out `interface`
(`cl_net::egress::probe_reachable`, which shells out to `ping -I`, the same
"shell out to a real network tool" convention `iptables` and `ip` use
elsewhere in this crate). If it answers, the kill-switch ruleset above is
built exactly as it would be with no fallback configured. If it doesn't —
timeout, no route, a missing `ping` binary, anything — the ruleset is
rebuilt pointed at `fallback.interface` instead, on this tick and every one
after until the primary starts answering again. There's no separate "back
up" step: since `apply_egress_iptables` always flushes and repopulates its
chains from scratch, switching back is just the same rebuild picking the
other interface once the probe succeeds again.

This only applies to `egress`-kind addresses. A `wireguard`-kind address can
carry a `fallback` block (the schema is shared), but the reconcile loop
never probes it — a wireguard tunnel doesn't have a "second interface" to
fail over to the way a plain egress address does.

## NAT networks

A `nat`-kind network is `egress`'s opposite number: instead of forcing a
service's outbound traffic out one named interface, it lets the node's own
routing table decide, exactly like an ordinary NAT'd docker bridge network
would. Useful for reaching addresses only the host's routing table knows how
to get to — a Tailscale or other VPN mesh peer, say — which a single fixed
`egress` interface cannot do, since that interface's kill-switch drops
anything that doesn't leave through it.

```yaml
networks:
  home:
    type: nat

services:
  uptime-kuma:
    image: louislam/uptime-kuma
    networks: [proxy, home]
```

No node address is declared or needed — a `nat` network takes no entry
under `nodes.<name>.network` at all, and one is rejected as invalid if
given. Every node implements it identically, so unlike `egress` or
`wireguard` it never restricts which node a service attached to it can land
on: the scheduler treats membership in `ClusterConfig::everywhere_networks()` as an
automatic pass in `cl_sched::place::rejection`, the same way a served
drive's name in `served_drives` bypasses the "does this node have a local
copy" check for a drive. The placement table in the ui (`ConstraintTable`)
mirrors this the same way, so a nat network never shows as missing from a
node that legitimately has nothing to configure for it.

There is no manual bridge or iptables kill-switch either: clouduler asks
docker to build and own an ordinary bridge network
(`cl_net::egress::nat_docker_name`, `Docker::ensure_nat_network`), and
docker's own MASQUERADE rule — which doesn't pin to one interface, unlike
`egress`'s — does the rest. Brought up the same way `egress` networks are,
on the same 10 second reconcile loop
(`crates/cl-daemon/src/egress.rs::RECONCILE_INTERVAL`), so adding one or
attaching a service to it needs no daemon restart.

Unlike `egress`, the subnet is not left to docker's own IPAM: it is derived
deterministically from the network's name (`cl_net::egress::nat_subnet`),
the same scheme `egress_subnet` uses in its own reserved `/16`. This matters
for a nat-attached client reaching a gated route (a proxied host on an
`private` network) on the *same* node: the destination address
is one the node already owns, so the kernel delivers the forwarded packet
straight to the local listener instead of routing it back out through
`POSTROUTING`, and MASQUERADE never runs. The proxy sees the container's raw,
unmasqueraded address on the nat network's own subnet rather than one inside
the target network's declared subnet. `cl-daemon`'s proxy wiring
(`trusted_overlay_subnets`) trusts every nat network's subnet for exactly
this reason, on every gated route regardless of which network it is
published on — a nat-attached client's traffic can be masqueraded out
whatever the host's routing table picks, so it can hairpin back into any
locally hosted route, not just one on a matching network name. This only
works because every node derives the same subnet for the same nat network
name without coordinating, same as the interface names and VXLAN VNIs above.

A service attaches to at most one network from `{egress, wireguard, nat}` at
once, alongside its normal overlay network, the same "one extra network,
attached after creation with its default route pointed at it" mechanism
`egress` uses (see above) — `nat` is simply a different kind entry in that
same set.
