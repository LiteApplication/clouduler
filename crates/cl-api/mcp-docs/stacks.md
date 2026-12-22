# Stack files

A stack file describes the services clouduler schedules. It is a Docker
Swarm / Compose v3 file: the subset clouduler understands, plus an
`x-clouduler` extension block for the parts compose has no concept of
(the reverse proxy, drives, node pinning). See `examples/stacks/gitlab.yaml`
and `examples/stacks/simple.yaml` for full examples, and `examples/cluster.yaml`
for the cluster model referenced below.

Any key clouduler doesn't understand is a parse error, not a silent no-op.
If a compose file uses `build:` or any other unsupported key,
loading the stack fails naming that key, rather than pretending it worked.

Parsing (`StackFile::parse`) only checks the file is internally consistent
and can be done without a cluster on hand (useful for linting). Checking a
stack against a specific cluster (`StackFile::validate`) additionally
confirms every network, drive and node it references actually exists there.

## Top level

```yaml
version: "3.8"   # accepted, ignored
services: {...}  # required
networks: {...}
volumes: {...}
configs: {...}
secrets: {...}
x-clouduler: {...}
```

- `version` is accepted and ignored.
- `networks` declares which cluster networks this stack's services attach
  to. Clouduler does not create custom docker networks: each name here must
  match a network declared in the cluster's `networks:` section. An entry
  takes no fields (`wan: {}` or `wan:`) or an `allowed` list, see "Restricting
  what a stack can reach" below.
  A service may name at most one network of the cluster's `egress` kind
  alongside its usual (non-egress) network — see `docs/networking.md`'s
  "Egress networks" section. It gets a second, NAT'd attachment forcing its
  outbound traffic out that network's host interface, and the scheduler
  restricts it to nodes that implement that network automatically; no
  `deploy.placement.constraints` entry is needed for that part.
  A `container` network (traffic for an address range routed through a router
  container, see `docs/networking.md`'s "Container networks") can be listed
  too; every node implements it. A container network with subnet `0.0.0.0/0`
  counts toward the one-egress-network limit. It takes no `allowed` list, and
  the router service itself must not list its own network.
- `volumes` is accepted for compose compatibility but not used: a service
  references drives directly through its own `volumes:` list (see below).
- `configs`/`secrets` declare cluster objects. An entry with `file:` bundles
  that file's content with the stack at deploy time (or, from the web ui,
  whatever you type or upload into the matching field); one with no `file:`
  refers to an object that must already exist. Either way, a service mounts
  one by name through its own `configs:`/`secrets:` list — see
  `docs/secrets.md`.

## Restricting what a stack can reach

By default a stack's containers may reach whatever the network lets them. A
network entry can carry an `allowed` list that turns this around: anything not
listed is denied.

```yaml
networks:
  tailscale:
    allowed:
      - cloud.home.liteapp.fr          # hostname: checked by the reverse proxy
      - "service.home.liteapp.fr:22"   # host:port: checked by the firewall
  public:
    allowed:
      - auth.liteapp.fr               # a public route of this cluster: proxy check
```

| Entry | Enforced by | Meaning |
| --- | --- | --- |
| `host` | reverse proxy | requests for any other host of a route published on this network get an explicit `403` |
| `*.suffix` | reverse proxy | exactly one extra label, like a wildcard route; never the apex |
| `host:port`, `host:lo-hi` | host firewall (iptables) | only this destination address and port range |
| `host:port/udp` | host firewall | protocol is `tcp` unless given; `tcp` and `udp` only |

* `allowed` absent means no restriction. `allowed: []` denies everything
  except the stack itself. A key with no value (`allowed:`) is an error, so
  commenting out every entry cannot silently open the stack up.
* Traffic inside the stack is always allowed, on any port, when it goes to a
  sibling service by its service name (`db:5432`, `http://app:8080`): that stays
  on the stack's own subnets and never reaches the proxy. A request to the
  stack's *own* route by hostname (`https://app.home.example.org`) goes through
  the proxy but is allowed too, on the network that route is published on.
* Names in `host:port` entries on `internal`, `private` and `public` networks are
  resolved by the node every 10 seconds; only the IPv4 addresses become grants
  (the overlay has no IPv6). A name that does not resolve, and has never resolved, grants nothing.
* An IPv4 or IPv6 literal is accepted in both forms. With a port an IPv6
  literal needs brackets (`[2001:db8::1]:443/tcp`); without one it is bare
  (`2001:db8::1`, brackets optional). A bare literal such as `::1:80` that could be address plus port is rejected: write `[addr]:port` or `[addr]`. The overlay has no IPv6, so an IPv6 entry only does anything
  on an `egress`, `wireguard` or `nat` network.
* The restriction is per stack and applies to every service in it.
* On `internal`, `private` and `public` networks, a `host:port` entry must sit
  on the network the stack's containers live on (the internal or private
  network if the stack declares one, else the public one); hostname entries may
  sit on any of the stack's networks and limit the routes published on that
  network. See "Per-stack restrictions" in `docs/networking.md` for exactly what
  the firewall does and does not grant.
* A managed private network (`managed: true` in the cluster config) is never the
  stack's overlay: a service that lists it is attached to it in addition. If the
  stack has no other internal, private or public network, that managed network is
  the container's primary network. A stack's `allowed` list applies to what its
  overlay sends into a managed subnet like any other destination (the firewall
  evaluates it before the managed network's own accept rules, so only the
  listed `host:port` entries get through); it does not filter traffic a
  container sends directly out of its own managed interface.
* `egress`, `wireguard` and `nat` networks take a list too, which works
  differently: see "Restricting the outside" below.
* A `container` network takes no list: the router container decides what is
  reachable, and a list is a validation error.

Things to know before relying on it:

* Each list is scoped to its own network. A hostname list restricts only the
  routes published on that network; a stack with `tailscale.allowed: []` still
  reaches routes on `wan` unless `wan` has a list too. The firewall follows the
  network the containers live on.
* A hostname that is not a route this cluster publishes matches nothing: the
  list limits what the proxy serves, it does not make the name reachable.
* The firewall covers TCP/UDP only (IPv4 on overlay networks). Every other protocol (ICMP, SCTP)
  leaving the stack is dropped; ICMP echo to the node is the one exception.
* Name resolution (DNS) and the proxy ports stay reachable so hostnames and
  routes work at all.
* A connection already open when a grant is removed keeps running until it
  ends; new connections are refused at once.
* `host:port` entries take no wildcard.
* The firewall and the proxy identify a stack by its overlay subnet on the
  restricted network. A service that also joins an `egress` network leaves
  through that network's bridge instead, so `allowed` does not apply to what
  it sends that way: a hostname the internal DNS answers with a node address
  (for example `auth.example.org` -> the node's internal address) is then
  reached through the node's proxy as an unrestricted caller, and the egress
  network itself does not filter destinations other than the interface it
  leaves by, so private ranges reachable from that interface stay reachable.
  Treat `allowed` as a limit on the stack's overlay networks, not as a
  substitute for keeping a service off an egress network.

### Restricting the outside

A list on an `egress`, `wireguard` or `nat` network (the networks a service
leaves the cluster through) limits what the stack's containers can reach out
there. Deny by default once the key is present, allow everything when it is
absent, as everywhere else.

```yaml
networks:
  internal: {}
  vpn:                                # an egress, wireguard or nat network
    allowed:
      - api.github.com                # this name, any port
      - "*.githubusercontent.com"     # any name below it, never the apex
      - "*.docker.io:443"             # a wildcard may take a port here
      - 192.0.2.10                    # an IPv4 literal, any port
      - "[2001:db8::1]:443"            # an IPv6 literal needs brackets with a port
      - "198.51.100.7:5432"           # literal plus port
      - "registry.example.org:443/tcp"
```

* A hostname or wildcard is allowed on the addresses the stack's own DNS
  lookups of it return. The cluster resolver sees every lookup, so the grant is
  in the firewall before the answer reaches the container; nothing is resolved
  ahead of time. An address stays allowed for the record's TTL or five minutes,
  whichever is longer, and a new lookup renews it. A connection already open is
  never cut.
* `*.suffix` matches any number of labels below the suffix (`a.b.suffix` too),
  not the suffix itself. Wildcards are accepted on these networks only.
* An entry without a port allows every port and protocol to the address; with
  one (`host:port`, `host:lo-hi`, `/udp`) only that.
* Because it hangs on the resolver, the stack must also be on an `internal`,
  `private` or `public` network, whose gateway its containers use for DNS. A
  container that skips the resolver and dials an address it knows reaches it
  only if the address is a literal in the list, or was returned to another
  lookup of the same stack for an allowed name.
* The list applies to every container of the stack on that network, and to
  nothing else on the bridge. Containers are recognised by the address they
  hold on the bridge, read once a second, so a new container can reach anything
  for up to a second after it starts.
* The stack's own DNS only: names resolved by anything other than the cluster
  resolver are not seen. A name is granted both its A and AAAA answers; IPv6 is
  routed out these networks as described in networking.md, and an IPv6 literal
  is accepted.
* A route this cluster publishes on a `public` network (`auth.example.org`) is
  not an outside destination for this purpose: the cluster resolver answers it
  with the node's own proxy, not from upstream, so no grant is ever made for it
  and an entry for it here does nothing. List it on the stack's `public`
  network instead, where the proxy checks it. A stack that has no internal or
  private network (only `public` plus the egress network) has no pinned route
  to the proxy, so the proxy sees it as an unrestricted caller and the list is
  not enforced against it; the entry is still the right place for it.

#### Reaching a route of this cluster from an egress stack

A stack does not have to join a `public` network to call a hostname the
cluster publishes on one (an identity provider, say). The cluster resolver
answers every such name with the local node's proxy over the internal network,
for any container, so the call never leaves through the egress bridge. That
gives two separate controls, and a stack that only calls such routes needs no
egress access at all:

```yaml
networks:
  tailscale:                          # internal: the stack's overlay
    allowed: []
  wan:                                # egress: the outside world
    allowed: []                       # nothing leaves directly
  public:                             # declared only to carry the proxy list
    allowed:
      - auth.example.org              # the only public route it may call

services:
  app:
    networks: [tailscale, wan]        # not `public`
```

* The `public` list is enforced by the proxy, so it works although no service
  attaches to `public`. A network used only by an `allowed` list does not add
  a placement requirement: the service can run on a node with no `public`
  address.
* Put the route's hostname in the `public` list, never in the egress list:
  the egress list only governs names resolved upstream, so an entry there for
  a cluster-published route does nothing.
* Whatever is not a route of this cluster (the open internet) is governed by
  the egress list alone. `allowed: []` there blocks it; add hostnames,
  wildcards or `host:port` entries to open specific destinations.
* The stack needs an internal or private network (`tailscale` above), both
  for the resolver and so the proxy can identify the stack by its overlay
  subnet and apply the `public` list to it.

## Services

```yaml
services:
  gitlab:
    image: gitlab/gitlab-ce:16.9.1-ce.0
    hostname: gitlab-host
    read_only: false
    command: ["gitlab-ctl", "reconfigure"]
    entrypoint: /bin/sh
    environment:
      FOO: bar
    labels:
      team: infra
    volumes:
      - fast/gitlab-data:/var/opt/gitlab
    ports:
      - "8080:80"
    networks: [wan]
    depends_on: [db]
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost/-/health"]
      interval: 30s
    restart: unless-stopped
    user: "1000:1000"
    working_dir: /app
    cap_add: [NET_ADMIN]
    cap_drop: [ALL]
    sysctls:
      net.core.somaxconn: "1024"
    stop_grace_period: 30s
    stop_signal: SIGINT
    deploy: {...}
    x-clouduler: {...}
```

A service name must be a valid DNS label (lowercase letters, digits and
hyphens, not starting or ending with one) because it becomes the service's
overlay hostname.

- `image` is required; there is no `build:` support.
- `hostname` overrides the container's hostname. Independent of the service
  name, which is what other services on the same stack use to reach it over
  the overlay.
- `read_only` (default `false`) makes the container's root filesystem
  read-only. A service that writes outside its declared volumes fails loudly
  instead of quietly accumulating state nothing backs up.
- `command`/`entrypoint` accept either a shell string or an exec array.
- `environment` accepts a mapping or a `KEY=value` list.
- `env_file` is not supported yet: a stack that sets it is rejected. Move
  its entries into `environment` instead.
- `labels` accepts a mapping or a `key=value` list.
- `networks` entries must be declared in the stack's own top-level
  `networks:` section.
- `depends_on` accepts a list of service names; every name must be another
  service in the same stack, and a service cannot depend on itself, directly
  or through a cycle. It has compose's `service_started` meaning: an instance
  is not created until every service it depends on has at least one instance
  running (on any node). Until then it shows as `waiting` with the reason
  `waiting for <service>`, which is not an error and not a problem. The gate
  applies only to the first creation of a container: one that already exists
  is never stopped, and is restarted normally, if a dependency goes down
  later, and an image update of a running instance is not held back. A
  dependency that is intentionally stopped, or has no instances (for example
  `replicas: 0`), still blocks, so remove the `depends_on` or start the
  dependency. It waits for "running", not "healthy".
- `sysctls` accepts a mapping or a `key=value` list.
- `stop_grace_period` and all `deploy:` durations use humantime syntax
  (`30s`, `2m`, `1h30m`).
- `stop_signal` overrides the signal sent on a graceful stop (e.g. `SIGINT`
  for a database that treats `SIGTERM` as a slow, wait-for-clients shutdown).
  Left unset, the image's own `STOPSIGNAL` applies (usually `SIGTERM`). Must
  be a `SIG*` name or a plain signal number.
- `restart` is one of `no`, `always`, `on-failure`, `on-failure:N`,
  `unless-stopped`.
- `logging` takes a `driver` (`json-file`, `local`, `journald` or `none`) and
  its `options` (for example `max-size: 10m`, `max-file: 3`). Unset values
  come from `logging` in cluster.yaml, which caps every container's logs by
  default. Remote drivers (syslog, fluentd, gelf) are refused.

### Volumes

Compose host binds and named volumes are replaced by clouduler's drive
syntax, so every persistent volume lives on a drive the cluster can
replicate and migrate between nodes:

```yaml
volumes:
  - fast/gitlab-data:/var/opt/gitlab       # drive/volume:/container/path
  - fast/gitlab-config:/etc/gitlab:ro      # read-only
  - /tmp/scratch                           # anonymous, no drive backing
  - type: tmpfs                            # in-memory, no drive backing
    target: /cache
    tmpfs:
      size: 64m
```

`drive/volume:/container/path[:ro]` parses into
`VolumeMount { drive, volume, target, read_only }`. A plain container path
with no source is accepted as an anonymous volume (`drive`/`volume` are
`None`). A host path on the left (anything starting with `/`) is rejected:
volumes must live on a drive so they can be replicated and migrated, and a
host bind ties the container to one machine's filesystem.

A `type: tmpfs` long-form entry is an in-memory volume backed by no drive at
all — its contents don't survive a container restart and are never
replicated. `tmpfs.size` is optional (a bare number or `64m`/`64MiB`); left
unset, docker's own default (half the host's RAM) applies. `type: bind` is
rejected for the same reason a bare host path is: volumes must either live on
a drive or be explicitly in-memory, never tied to one machine's filesystem.

### Ports

The compose short and long forms are both supported:

```yaml
ports:
  - "8080:80"                    # published:target, tcp
  - "127.0.0.1:8080:80/tcp"      # host_ip:published:target/protocol
  - "8080-8090:80-90"            # ranges
  - target: 80
    published: 8080
    protocol: udp
    mode: host                   # optional, and the only supported value
```

A published port is always bound directly on the node running the container
— clouduler has no swarm-style ingress mesh, so there is nothing for a
request landing on a *different* node to be relayed through. `mode: host`
(the long form only; the short string syntax has no room for it) says this
explicitly and matches what happens by default. `mode: ingress` is accepted
syntax, so a stack file copied from real swarm doesn't fail to parse on the
field alone, but is rejected as a value: there is no mesh to back it. For a
raw port that should be reachable on whichever node currently runs the
container, forwarded over the overlay, use `x-clouduler.expose` instead.

## `deploy`

```yaml
deploy:
  replicas: 2
  mode: replicated            # or global
  placement:
    constraints:
      - "node.hostname==n1"
  resources:
    limits: { cpus: "1.0", memory: 512M }
    reservations: { memory: 128M }
  restart_policy:
    condition: on-failure
    delay: 5s
    max_attempts: 3
    window: 30s
  update_config:
    parallelism: 1
    delay: 10s
    order: start-first
    failure_action: rollback
```

A `node.hostname==<name>` or `node==<name>` placement constraint is checked
against the cluster's node names when validating against a cluster; other
constraint forms are accepted but not interpreted.

## `x-clouduler`

Clouduler's own extensions. Can be set per service, and once at the top
level of the stack for stack-wide defaults (`auto_update`, `node`,
`volume_sync`) that services inherit unless they set the same field
themselves.

```yaml
x-clouduler:
  auto_update: false
  node: n1

services:
  gitlab:
    x-clouduler:
      proxy: [...]
      expose: [...]
      volume_sync: {...}
      auto_update: true   # overrides the stack default for this service
      node: n2             # overrides the stack default for this service
```

### `proxy`

HTTP routes published through the reverse proxy.

```yaml
proxy:
  - host: gitlab            # bare label gets the network's domain appended
    network: wan             # which declared network publishes this route
    port: 80                 # container port
    path_prefix: /git        # optional
    tls: true                # default true
    middlewares: [redirect_https, strip_prefix]
    sticky: true              # optional

    # Reverse proxy behaviour, all optional
    max_body_size: 10MB       # 413 above this; unset means no limit
    websockets: true          # default true
    preserve_host: false      # default false
    response_timeout: 30s     # unset: 30s (none when http2); 0s: no limit
    http2: false              # default false; true = h2c to the container (gRPC)
    cloudflare_proxy: false   # default false; public networks only
    private_shortcut: true     # default true; false = no private-network DNS shortcut, any route network
```

Fields: `host` (a bare label like `gitlab` is qualified with the network's
domain, e.g. `gitlab.example.com`; a name containing a dot is used as is;
a name ending in a dot, e.g. `gitlab.example.net.` — the DNS zone-file
convention for "this is already absolute" — is also used as is, with the dot
itself stripped, and additionally marks the hostname as one that may not
belong to any configured Cloudflare zone: see "Certificates for a domain
outside Cloudflare" in `docs/proxy.md`), `network` (must be declared in the
stack and have a domain in the cluster: an HTTP route needs somewhere to
qualify its hostname against), `port`, and the optional `path_prefix`, `tls`
(defaults to `true`), `middlewares` and `sticky`.

#### Reverse proxy settings

Every one of these is optional, and the default is the behaviour that existed
before it was configurable, so adding them to an existing stack changes
nothing until you set one.

| Field | Default | What it does |
| --- | --- | --- |
| `max_body_size` | unlimited | Largest request body to forward. A declared `Content-Length` over the cap is refused with 413 before the body is read at all; a chunked body is cut off mid-stream once it passes the cap. Accepts `10MB`, `10MiB`, `10M` or a plain byte count. |
| `websockets` | `true` | Whether `Upgrade` requests are proxied. Turning it off answers them with 400, which is worth doing on a route that should never see one. |
| `preserve_host` | `false` | Forward the client's `Host` instead of rewriting it to the backend's address. Needed by anything that builds absolute URLs or virtual hosts on the header. |
| `cloudflare_proxy` | `false` | Publish the hostname's DNS records with Cloudflare's proxy (orange cloud) on. Only valid on a `public` network (validation fails otherwise). Applies per hostname: it is on only when *every* route behind that host and network (all paths, all services) sets it; a route without it, or a static route, redirect or login portal on the same host that leaves its own `cloudflare_proxy` off, keeps the record DNS-only. Names are compared fully qualified. |
| `private_shortcut` | `true` | The private-network shortcut. Valid on a route on any network. With `proxy.dns_server` on, a client inside an internal or private network is by default answered with the node's address on that network, so a public route is reachable over the private network. Set `false` to close that shortcut: every client is answered with the route's own public address instead. It only changes DNS answers; a direct connection to a node's private IP still reaches the proxy. Off for a hostname as soon as any route behind it sets `false`. |
| `response_timeout` | 30s (none when `http2`) | How long the backend has to return response headers, connection time included. Answers 504 when it runs out. `0s` removes the limit. It only covers headers: bodies and trailers stream untimed, but a backend that is slow to *start* answering will be cut off. |
| `http2` | `false` | Talk cleartext HTTP/2 (h2c, prior knowledge) to the container instead of HTTP/1.1; required for gRPC. Per route, so several `path_prefix` routes on one host and port can mix h2c and HTTP/1.1. Bodies and trailers stream both ways unbuffered. The HTTPS listener itself always offers h2 and http/1.1. |

Byte sizes take decimal (`kb`, `mb`, `gb`) or binary (`kib`, `mib`, `gib`)
suffixes; a bare `k`/`m`/`g` is binary, and a plain number is bytes.

#### Middlewares

A middleware that needs no settings is named as a plain string. One that does
takes a single key map:

```yaml
middlewares:
  - redirect_https
  - strip_prefix
  - headers:
      request:                   # set on the way to the container
        X-Real-Source: clouduler
      response:                  # set on the way back to the client
        Cache-Control: no-store
      remove_request: [X-Debug]
      remove_response: [Server]
  - cors:
      origins: ["https://app.example.com"]   # or ["*"] for any origin
      methods: [GET, POST]                    # default: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS
      headers: []                             # empty echoes the browser's requested headers
      allow_credentials: false
      max_age: 10m
  - redirect_regex:
      regex: "^https://old\\.example\\.com/(.*)"
      replacement: "https://new.example.com/$1"
      permanent: true                             # default true: 301/308 vs 302/307
```

- `redirect_https`: answer plain HTTP with a redirect to the same URL over TLS.
- `strip_prefix`: remove the route's `path_prefix` before forwarding.
- `headers`: header rewriting in both directions. `request` and `remove_request`
  apply on the way to the container, `response` and `remove_response` on the
  way back. Header names and values are validated when the stack is.
- `cors`: cross-origin access control. An `OPTIONS` preflight is answered
  directly, without reaching the container; a real request from an allowed
  origin gets `Access-Control-Allow-*` added to the response. `origins:
  ["*"]` cannot be combined with `allow_credentials: true` — browsers reject
  that pairing, so it is rejected here instead of failing confusingly at
  request time.
- `redirect_regex`: rewrites the request's URL via regex and redirects to the
  result, instead of proxying to a backend. Matched against the *full*
  request URL (`scheme://host/path?query`, not just the path), so a rewrite
  can change the host too. `replacement` may use `$1`, `$2`, ... from the
  regex's capture groups. A request that doesn't match falls through to
  normal proxying. `permanent` (default `true`) picks 301/308 vs 302/307.

Naming `headers`, `cors` or `redirect_regex` as
a bare string is an error, since none of them do anything useful without
settings.

### `expose`

Non-HTTP ports routed over the overlay network rather than the reverse
proxy, for protocols like SSH that aren't HTTP.

```yaml
expose:
  - port: 22            # container port
    published: 2222      # port published on the network
    protocol: tcp         # tcp or udp, default tcp
    network: tailscale     # which declared network publishes it
    proxy_protocol: false   # announce the real client, default false
```

#### `proxy_protocol`

A published port is forwarded **in userspace**, so the backend sees a
connection from the node's own address on the container bridge — never the
client's. For most services that only makes the access log less useful. For
anything that decides per client address (rate limits, fail2ban, allowlists)
it is dangerous: every client looks identical, so one abusive client gets the
*relay* banned and takes every other client down with it.

Setting `proxy_protocol: true` prepends a [PROXY protocol
v2](https://www.haproxy.org/download/2.8/doc/proxy-protocol.txt) header to
each backend connection, carrying the real client and the address it
connected to.

TCP only — the header goes at the head of a stream, and UDP has none, so the
combination is rejected at validation rather than ignored.

**Enable it on the backend first.** The header is extra bytes ahead of the
protocol, so a backend that is not expecting one sees a malformed request.
Servers that support it usually gate on a trusted-proxy list, and typically
reject a header arriving from an address not on that list — which means
turning this on before the backend trusts the node takes the service down
completely. Turn it on in the backend, confirm it still works without a
header (most implementations accept both from a trusted address), then set
this.

### `volume_sync`

Per-volume override of the drive's default replication interval. Replication
cannot be turned off per volume: `enabled` is rejected, because failover only
starts an instance on a node holding a current copy of every volume it mounts.

```yaml
volume_sync:
  gitlab-data:
    interval: 5m         # never shorter than 30s; the shortest across mounting services wins
    before: Checkpoint   # service level only: an action to run before each replication
    after: Resume        # ... and after it
```

`before`/`after` name an [`action`](#actions) of the same service and are
rejected on the stack-wide `x-clouduler.volume_sync`. See `actions` for how
they behave.

`StackFile::sync_interval(service, volume, cluster)` resolves, in order: the
service's own `volume_sync` entry for that volume, then the stack-wide
`x-clouduler.volume_sync` entry for that volume, then the backing drive's own
`sync_interval` in the cluster config.

### `auto_update`

```yaml
auto_update: true                              # same as "apply", delay 0
auto_update: notify                            # only raise the update.available alert
auto_update: { mode: apply, delay: 24h }       # wait 24h after the check that saw the new digest
```

What happens when the registry serves a newer digest for the service's tag,
found at the leader's registry checks (`updates.check_interval`, default 6h).
`true`/`"apply"` updates the instance through the same pipeline as the Updates
page's button, `"notify"` only raises an alert, `false` (the default) does
nothing. Set at the stack level as a default; a service overrides it field by
field (`mode`, `delay`). Never applied during emergency mode, to a stopped or
mid-update instance, or again for a digest whose automatic update failed.

### `node`

```yaml
node: n1
```

Pins the service to a specific node by name, instead of letting the
scheduler place it. Must name a node declared in the cluster.

### `actions`

```yaml
actions:
  Reset WAL:
    cmd: pg_resetwal -f /var/lib/postgresql/data   # string runs as `sh -c`; or an exec array
    user: postgres                                  # optional
    timeout: 1m                                     # optional, default 30s, max 5m
    confirm: true                                   # optional, default false: ask before running
    show_in_ui: true                                # optional, default true: false hides the button
    standalone: true                                # optional, default false: run in its own container
    image: postgres:16                              # optional, needs standalone: run this image instead of the service's
```

Predefined commands shown as buttons on the instance page. The key is the
button's label. Clicking one runs the command immediately in that instance's
container and shows its exit code and output. `confirm: true` asks first in
the UI. `show_in_ui: false` removes the button and refuses running the action
from the UI or API; it can then only run as a `volume_sync` hook (below).

`standalone: true` runs the command in a one-off container instead of inside
the service's own. The service is stopped meanwhile and the one-off container
takes its place (same image, env, mounts, devices, limits, primary network and
address; no published ports or healthcheck; the image entrypoint is cleared so
`cmd` is the whole command). Use it for work that needs the service down,
such as `pg_resetwal` on a data directory. The service is started again
afterwards. `image:` swaps the one-off container's image (pulled first if
missing); it is only allowed with `standalone: true`. A standalone action
cannot be a `volume_sync` hook.

An action can also run around a volume's replication, with `before` and
`after` on that volume's `volume_sync` entry (service level only):

```yaml
x-clouduler:
  actions:
    Checkpoint: { cmd: psql -U postgres -c CHECKPOINT, user: postgres }
  volume_sync:
    data: { before: Checkpoint }
```

They run in this service's running containers on the node holding the
volume's primary copy. If `before` fails, that replication is skipped and
retried at the next interval. `after` runs after every attempt, including a
skipped one, so a `before` that paused something is always undone. Only the
scheduled replication runs hooks, not migrations or manual syncs. Admin only; only commands
written here can run.

### `docker_socket`

```yaml
docker_socket:
  target: /var/run/docker.sock   # path inside the container
  read_only: false                # default false
  mode: local                     # local (default) or clouduler
```

Bind-mounts the host's docker socket into the container, so it can control
docker itself — build images, launch sibling containers, and so on. This is
the one deliberate bind-mount escape hatch in clouduler: every other mount
has to live on a drive so it can be replicated and migrated (see
[Volumes](#volumes)), but the docker socket is neither data nor something a
drive could back.

`target` is required; `read_only` defaults to `false` since most docker
clients need to create and start containers, not just inspect what's
running.

`mode: clouduler` mounts clouduler's own socket instead of the node's real
one. It speaks only the read-only image endpoints that scanners such as
grype and syft use (`docker:<image>` sources), answered from the images on the
node the container runs on (`pull` fetches a missing one). Everything else is refused with a 403. It requires
`read_only: true`; a read-write socket in this mode is rejected at deploy.

With the default `mode: local`, granting this is equivalent to giving the container root on the host:
anything with write access to the socket can launch a privileged container
and mount the host filesystem into it. Only set it on services you already
trust with root.

### `colocate`

```yaml
colocate: [worker, cache]
```

Other services in the same stack that must always land on the same node as
this one. Transitively closed: if `a` colocates with `b`, and `b` with `c`,
all three end up on the same node even though `a` never named `c` directly.
Every name must be a service declared in the same stack, and a service
cannot name itself.

Uses the same placement mechanism as `x-clouduler.proxy` hostname
colocation: a node already hosting one member of the group anchors the
rest, an empty cluster picks the least loaded eligible node for the whole
group, and a colocated instance never takes part in rebalancing (moving one
member alone would break the group). Conflicting constraints across a group
(e.g. two members pinned to different nodes) leave the group unplaceable
rather than silently splitting it across nodes.

### `alerts`

```yaml
x-clouduler:
  alerts:
    mute: [instance.unhealthy, volume.*]
    severity: {instance.exited: critical}
    logs:
      - match: "FATAL"
        severity: critical
```

Per-stack control over alerts (`docs/alerts.md`). Valid at stack level and
inside a service's own `x-clouduler`; the service block is merged over the
stack block. `alerts: false` disables every alert of the stack or service.
`mute` lists catalog event keys or a category prefix ending in `.*`;
`severity` overrides an event's severity; `logs` are rules that raise
`log.match` when a container prints a matching line (`match` or `regex`,
`ignore_case`, `severity`, `title`, `cooldown`, `stream`, and at stack level
`services`). Unknown event keys, bad regexes and `services` on a service's own
rule are rejected when the stack is validated.

### `terraform`

`terraform` binds the service's OpenTofu module (stored with the stack, not in this file) to its inputs. Having a module is enough to run it. This block adds:

- `secrets`: cluster secrets passed as `TF_VAR_<var>`, to plan and apply only.
- `configs`: cluster configs passed as `TF_VAR_<var>`, written to a file at `path` in the run directory, or both.
- `vars`: plain strings passed as `TF_VAR_<name>`.
- `outputs`: list of `{output, secret | config}`. After each successful apply the named module output is written to that cluster secret or config (string as is, anything else JSON-encoded; secrets are sealed). Unchanged values are skipped. A changed object restarts the running containers that use it, one at a time per service. The target may not be an input of the same module or a `file:` object of the stack. Outputs are not requirements: a stack that uses the object can be deployed before the module has applied, and its containers start once the object exists.
- `enabled: false` pauses the module.

Valid at service level only. Variable names start with a letter or `_` and contain only letters, digits, `_` and `-`, and each name is bound once across the three lists. A config needs `var`, `path`, or both. A `path` is relative, has no `..`, `.` or empty part, and does not end in `.tf` or `.tfstate`. `clouduler_stack`, `clouduler_service` and `clouduler_instance` are set by Clouduler and override a binding of the same name.

## OpenTofu modules

A module is one `.tf` file per service, stored with the stack. Set them with the `terraform` argument of `deploy_stack`: a map of service name to module text. Omitted, the stored modules stay. Given, the map replaces them all, and an empty map forgets them. A module may not contain a `backend` or `cloud` block, and must not hold secret values.

Clouduler runs a module once its service is healthy, when the module, a bound secret or config, or the service's image changes, or when asked with the `terraform_run` tool (`service`, and `mode` set to `plan` or `apply`). Read the outcome with `get_stack`. A failed run is not retried until something changes. Needs a `terraform:` section in cluster.yaml.

## Validation

`StackFile::parse` runs syntax-only checks that don't need a cluster:

- service names are valid DNS labels
- `depends_on` targets exist in the same stack
- `env_file` is rejected while unsupported
- `networks` referenced by a service are declared in the stack's own
  `networks:` section
- no two services publish the same `protocol`/port, across both `ports:`
  and `x-clouduler.expose`
- `x-clouduler.colocate` targets name a real service in the same stack, and
  a service does not name itself
- `x-clouduler.terraform` variable names, duplicate bindings and config `path`s

`StackFile::validate(&cluster)` runs the above plus cross-checks against a
`ClusterConfig`:

- every declared stack network exists in the cluster
- every drive referenced by a volume exists in the cluster
- `x-clouduler.proxy[].network`/`x-clouduler.expose[].network` name a
  declared cluster network; a proxy route on a network with no domain is
  an error
- `node.hostname==<name>`/`node==<name>` placement constraints, and
  `x-clouduler.node` pins (service level and stack level), name real
  cluster nodes

Every error names the config path that failed, e.g.
`services.gitlab.x-clouduler.proxy[0].network`.
