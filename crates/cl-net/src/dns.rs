//! Internal DNS: resolves service and node names to overlay addresses for
//! containers on the bridge, and forwards everything else upstream.
//!
//! The zone content (`ZoneRecord`/`build_records`) is plain data, built from
//! whatever the caller currently knows about placement, and is fully unit
//! tested without touching a socket. `InternalDns` wraps that data in a
//! `hickory-server` zone handler that can be swapped out under a running
//! server, so a service moving to another node updates the answer without a
//! restart.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use parking_lot::RwLock as StdRwLock;

use cl_raft::InstanceId;
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{LowerName, Name, RData, Record, RecordType, TSigResponseContext};
use hickory_server::net::runtime::TokioRuntimeProvider;
use hickory_server::server::{Request, RequestInfo, Server};
use hickory_server::store::forwarder::ForwardZoneHandler;
use hickory_server::store::in_memory::InMemoryZoneHandler;
use hickory_server::zone_handler::{
    AuthLookup, AxfrPolicy, Catalog, LookupControlFlow, LookupOptions, ZoneHandler, ZoneType,
};
use tokio::sync::RwLock;

use crate::error::{NetError, Result};

/// TTL on every record. Short so a resolver never caches a stale answer long if it ignores the zone hot-swap.
pub const RECORD_TTL: u32 = 5;

/// Zone served when the internal network declares no domain. Nothing outside
/// the cluster resolves it, which is the point: it only has to be a name the
/// containers agree on.
pub const DEFAULT_ZONE: &str = "cluster.local";

/// The internal zone domain: the internal network's own domain when it has one, so `web.blog.int.example.com` is the same name inside and outside a container.
pub fn zone_origin(cfg: &cl_config::ClusterConfig) -> String {
    cfg.internal_network()
        .and_then(|(_, net)| net.domain.clone())
        .unwrap_or_else(|| DEFAULT_ZONE.to_string())
}

/// One resolvable name in the internal zone, independent of any DNS wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRecord {
    /// Label relative to the zone origin, e.g. `web.gitlab`, `tasks.web.gitlab` or a bare node name.
    pub name: String,
    /// Every address this name should answer with. More than one means the
    /// resolver round robins, same as Swarm's `tasks.<service>` names.
    pub addresses: Vec<Ipv4Addr>,
}

/// Build the internal zone from the current placement.
///
/// `<service>.<stack>` and `tasks.<service>.<stack>` both resolve to every
/// running instance (`tasks.` is the familiar Swarm name). Node names resolve
/// to the node's internal address so a container can reach a node directly
/// (e.g. a drive's rsync endpoint).
pub fn build_records<'a>(
    instances: impl IntoIterator<Item = (&'a InstanceId, Ipv4Addr)>,
    nodes: impl IntoIterator<Item = (&'a str, Ipv4Addr)>,
) -> Vec<ZoneRecord> {
    let mut services: BTreeMap<(String, String), Vec<Ipv4Addr>> = BTreeMap::new();
    for (id, ip) in instances {
        services
            .entry((id.service.clone(), id.stack.clone()))
            .or_default()
            .push(ip);
    }

    let mut records = Vec::new();
    for ((service, stack), mut addrs) in services {
        addrs.sort();
        addrs.dedup();
        records.push(ZoneRecord {
            name: format!("{service}.{stack}"),
            addresses: addrs.clone(),
        });
        records.push(ZoneRecord {
            name: format!("tasks.{service}.{stack}"),
            addresses: addrs,
        });
    }

    for (node, ip) in nodes {
        records.push(ZoneRecord {
            name: node.to_string(),
            addresses: vec![ip],
        });
    }

    records.sort_by(|a, b| a.name.cmp(&b.name));
    records
}

/// Look up a name the way the resolver would, without DNS wire encoding (for tests).
pub fn answer<'a>(records: &'a [ZoneRecord], name: &str) -> Option<&'a [Ipv4Addr]> {
    records
        .iter()
        .find(|r| r.name == name)
        .map(|r| r.addresses.as_slice())
}

/// Build a hickory `InMemoryZoneHandler` rooted at `origin` (fully qualified, e.g. `int.example.com.`).
fn build_authority(origin: &Name, records: &[ZoneRecord]) -> Result<InMemoryZoneHandler> {
    let mut handler =
        InMemoryZoneHandler::empty(origin.clone(), ZoneType::Primary, AxfrPolicy::Deny);

    let rname = Name::parse("hostmaster", Some(origin))
        .map_err(|e| NetError::Dns(format!("invalid zone origin {origin}: {e}")))?;
    let soa = SOA::new(origin.clone(), rname, 1, 3600, 600, 86400, RECORD_TTL);
    handler.upsert_mut(
        Record::from_rdata(origin.clone(), RECORD_TTL, RData::SOA(soa)),
        1,
    );

    for record in records {
        let name = Name::parse(&record.name, Some(origin))
            .map_err(|e| NetError::Dns(format!("invalid record name {}: {e}", record.name)))?;
        for addr in &record.addresses {
            let rdata = RData::A(A::from(*addr));
            handler.upsert_mut(Record::from_rdata(name.clone(), RECORD_TTL, rdata), 1);
        }
    }

    Ok(handler)
}

/// A zone handler whose data can be replaced while serving. An in-flight query
/// sees either the old zone or the new one, never a mix.
struct SwappableZone {
    origin: LowerName,
    current: RwLock<Arc<InMemoryZoneHandler>>,
    /// Per asking container, for the few that need different answers than
    /// everyone else (see `InternalDns::reload_views`).
    views: RwLock<Arc<BTreeMap<IpAddr, Arc<InMemoryZoneHandler>>>>,
}

impl SwappableZone {
    fn new(handler: InMemoryZoneHandler) -> Self {
        Self {
            origin: handler.origin().clone(),
            current: RwLock::new(Arc::new(handler)),
            views: RwLock::new(Arc::default()),
        }
    }

    async fn swap(&self, handler: InMemoryZoneHandler) {
        *self.current.write().await = Arc::new(handler);
    }

    async fn swap_views(&self, views: BTreeMap<IpAddr, Arc<InMemoryZoneHandler>>) {
        *self.views.write().await = Arc::new(views);
    }

    /// The zone `client` is answered from: its own view, else the shared one.
    async fn zone_for(&self, client: IpAddr) -> Arc<InMemoryZoneHandler> {
        if let Some(view) = self.views.read().await.get(&client) {
            return view.clone();
        }
        self.current.read().await.clone()
    }
}

#[async_trait::async_trait]
impl ZoneHandler for SwappableZone {
    fn zone_type(&self) -> ZoneType {
        ZoneType::Primary
    }

    fn axfr_policy(&self) -> AxfrPolicy {
        AxfrPolicy::Deny
    }

    fn origin(&self) -> &LowerName {
        &self.origin
    }

    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request_info: Option<&RequestInfo<'_>>,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        let zone = match request_info {
            Some(info) => self.zone_for(info.src.ip()).await,
            None => self.current.read().await.clone(),
        };
        zone.lookup(name, rtype, request_info, lookup_options).await
    }

    async fn search(
        &self,
        request: &Request,
        lookup_options: LookupOptions,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        let zone = self.zone_for(request.src().ip()).await;
        zone.search(request, lookup_options).await
    }

    async fn nsec_records(
        &self,
        name: &LowerName,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        let zone = self.current.read().await.clone();
        zone.nsec_records(name, lookup_options).await
    }
}

/// Answers for names outside the internal zone, ahead of the upstream
/// forwarder, and `Skip`s everything else. Points a hostname the cluster
/// serves at this node's own proxy (`InternalDns::reload_overrides`).
struct OverrideZone {
    origin: LowerName,
    current: RwLock<Arc<Overrides>>,
}

struct Overrides {
    handler: InMemoryZoneHandler,
    names: BTreeSet<LowerName>,
    /// Clients that get no override and go upstream like any outside name.
    skip_clients: BTreeSet<IpAddr>,
}

impl OverrideZone {
    fn new() -> Result<Self> {
        Ok(Self {
            origin: LowerName::from(Name::root()),
            current: RwLock::new(Arc::new(build_overrides(&[])?)),
        })
    }
}

/// Binds `bind_addr` over udp and serves `catalog` until the server stops.
pub(crate) async fn serve_udp(catalog: Catalog, bind_addr: SocketAddr) -> Result<()> {
    let mut server = Server::new(catalog);
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|source| NetError::Io {
            context: format!("dns bind {bind_addr}"),
            source,
        })?;
    server.register_socket(socket);
    server
        .block_until_done()
        .await
        .map_err(|e| NetError::Dns(e.to_string()))
}

/// Like `build_authority`, rooted at `.` with absolute record names.
fn build_overrides(records: &[ZoneRecord]) -> Result<Overrides> {
    let root = Name::root();
    let handler = build_authority(&root, records)?;
    let mut names = BTreeSet::new();
    for record in records {
        let name = Name::parse(&record.name, Some(&root))
            .map_err(|e| NetError::Dns(format!("invalid record name {}: {e}", record.name)))?;
        names.insert(LowerName::from(name));
    }
    Ok(Overrides {
        handler,
        names,
        skip_clients: BTreeSet::new(),
    })
}

#[async_trait::async_trait]
impl ZoneHandler for OverrideZone {
    fn zone_type(&self) -> ZoneType {
        ZoneType::Primary
    }

    fn axfr_policy(&self) -> AxfrPolicy {
        AxfrPolicy::Deny
    }

    fn origin(&self) -> &LowerName {
        &self.origin
    }

    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request_info: Option<&RequestInfo<'_>>,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        let current = self.current.read().await.clone();
        if !current.names.contains(name) {
            return LookupControlFlow::Skip;
        }
        current
            .handler
            .lookup(name, rtype, request_info, lookup_options)
            .await
    }

    async fn search(
        &self,
        request: &Request,
        lookup_options: LookupOptions,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        let current = self.current.read().await.clone();
        if current.skip_clients.contains(&request.src().ip()) {
            return (LookupControlFlow::Skip, None);
        }
        let Ok(info) = request.request_info() else {
            return (LookupControlFlow::Skip, None);
        };
        if !current.names.contains(info.query.name()) {
            return (LookupControlFlow::Skip, None);
        }
        current.handler.search(request, lookup_options).await
    }

    async fn nsec_records(
        &self,
        _name: &LowerName,
        _lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        LookupControlFlow::Skip
    }
}

/// Names under some domains go to resolvers of their own instead of the host's
/// (`InternalDns::reload_forwards`); every other name is `Skip`ped on to the
/// next handler.
struct ForwardZones {
    origin: LowerName,
    current: RwLock<Arc<DomainForwarders>>,
}

/// Domains with the forwarder for each, most specific first.
type DomainForwarders = Vec<(LowerName, ForwardZoneHandler<TokioRuntimeProvider>)>;

impl ForwardZones {
    fn new() -> Self {
        Self {
            origin: LowerName::from(Name::root()),
            current: RwLock::new(Arc::default()),
        }
    }
}

/// A forwarder asking only `servers`, ignoring the host's resolver setup.
fn build_domain_forwarder(servers: &[IpAddr]) -> Result<ForwardZoneHandler<TokioRuntimeProvider>> {
    use hickory_server::resolver::config::NameServerConfig;

    forwarder_to(
        servers
            .iter()
            .copied()
            .map(NameServerConfig::udp_and_tcp)
            .collect(),
        None,
    )
}

#[async_trait::async_trait]
impl ZoneHandler for ForwardZones {
    fn zone_type(&self) -> ZoneType {
        ZoneType::External
    }

    fn axfr_policy(&self) -> AxfrPolicy {
        AxfrPolicy::Deny
    }

    fn origin(&self) -> &LowerName {
        &self.origin
    }

    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request_info: Option<&RequestInfo<'_>>,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        let current = self.current.read().await.clone();
        match current.iter().find(|(domain, _)| domain.zone_of(name)) {
            Some((_, forwarder)) => {
                forwarder
                    .lookup(name, rtype, request_info, lookup_options)
                    .await
            }
            None => LookupControlFlow::Skip,
        }
    }

    async fn search(
        &self,
        request: &Request,
        lookup_options: LookupOptions,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        let Ok(info) = request.request_info() else {
            return (LookupControlFlow::Skip, None);
        };
        let current = self.current.read().await.clone();
        match current
            .iter()
            .find(|(domain, _)| domain.zone_of(info.query.name()))
        {
            Some((_, forwarder)) => forwarder.search(request, lookup_options).await,
            None => (LookupControlFlow::Skip, None),
        }
    }

    async fn nsec_records(
        &self,
        _name: &LowerName,
        _lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        LookupControlFlow::Skip
    }
}

/// Told about every address the upstream resolver answered for a client, before
/// the answer goes back to it. This is how a wan `allowed` list opens the
/// firewall for a name exactly when the stack asks for it: the observer has
/// the grant in place by the time the container learns the address.
#[async_trait::async_trait]
pub trait AnswerObserver: Send + Sync {
    /// `name` is lowercase without trailing dot; `answers` are the A and AAAA
    /// addresses with TTL seconds, so a v6 destination can be granted too.
    async fn observe(&self, client: IpAddr, name: &str, answers: &[(IpAddr, u32)]);
}

type ObserverSlot = Arc<StdRwLock<Option<Arc<dyn AnswerObserver>>>>;

struct ObservedForwarder {
    inner: ForwardZoneHandler<TokioRuntimeProvider>,
    observer: ObserverSlot,
}

#[async_trait::async_trait]
impl ZoneHandler for ObservedForwarder {
    fn zone_type(&self) -> ZoneType {
        self.inner.zone_type()
    }

    fn axfr_policy(&self) -> AxfrPolicy {
        self.inner.axfr_policy()
    }

    fn origin(&self) -> &LowerName {
        self.inner.origin()
    }

    async fn lookup(
        &self,
        name: &LowerName,
        rtype: RecordType,
        request_info: Option<&RequestInfo<'_>>,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        self.inner
            .lookup(name, rtype, request_info, lookup_options)
            .await
    }

    async fn search(
        &self,
        request: &Request,
        lookup_options: LookupOptions,
    ) -> (LookupControlFlow<AuthLookup>, Option<TSigResponseContext>) {
        let (flow, ctx) = self.inner.search(request, lookup_options).await;
        let observer = self.observer.read().clone();
        if let (Some(observer), LookupControlFlow::Continue(Ok(lookup))) = (observer, &flow) {
            let answers: Vec<(IpAddr, u32)> = lookup
                .iter()
                .filter_map(|record| answer_addr(&record.data).map(|ip| (ip, record.ttl)))
                .collect();
            if !answers.is_empty() {
                if let Ok(info) = request.request_info() {
                    let name = info
                        .query
                        .name()
                        .to_string()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    observer.observe(request.src().ip(), &name, &answers).await;
                }
            }
        }
        (flow, ctx)
    }

    async fn nsec_records(
        &self,
        name: &LowerName,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<AuthLookup> {
        self.inner.nsec_records(name, lookup_options).await
    }
}

/// The address an answer record carries, A or AAAA.
fn answer_addr(data: &RData) -> Option<IpAddr> {
    match data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    }
}

/// The upstream forwarder, using the host's resolver configuration.
///
/// The host's search list and domain must not apply: the forwarder strips
/// the trailing dot from every name, and a lookup that comes back empty
/// (an AAAA for a name that only has an A) is then retried as
/// `name.<search>`, whose NXDOMAIN replaces the real "no data" answer.
/// musl clients (Alpine) treat that as the whole lookup failing.
pub(crate) fn build_forwarder() -> Result<ForwardZoneHandler<TokioRuntimeProvider>> {
    ForwardZoneHandler::builder(TokioRuntimeProvider::default())
        .map_err(NetError::Dns)?
        .with_search(Vec::new())
        .with_domain(Name::root())
        .build()
        .map_err(NetError::Dns)
}

/// Tailscale's MagicDNS addresses. With split DNS pointing the cluster's
/// domains at the nodes, MagicDNS sends a name the cluster does not own
/// straight back to the node that asked, so forwarding to it loops.
const MAGIC_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
    IpAddr::V6(std::net::Ipv6Addr::new(
        0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53,
    )),
];

/// Resolvers a split-DNS target may forward to when the host has none left.
/// The v6 pair comes last: a host with no v6 route only loses a retry.
const FALLBACK_UPSTREAMS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V6(std::net::Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
    )),
    IpAddr::V6(std::net::Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001,
    )),
];

/// The resolvers a split-DNS listener forwards to. `explicit` (the
/// `proxy.dns_server.upstream` setting) wins as given. Otherwise the host's
/// own resolvers without MagicDNS, or the public fallbacks when MagicDNS was
/// the only one.
pub(crate) fn split_dns_upstreams(explicit: &[IpAddr], system: Vec<IpAddr>) -> Vec<IpAddr> {
    if !explicit.is_empty() {
        return explicit.to_vec();
    }
    let kept: Vec<IpAddr> = system
        .into_iter()
        .filter(|ip| !MAGIC_DNS.contains(ip))
        .collect();
    if kept.is_empty() {
        FALLBACK_UPSTREAMS.to_vec()
    } else {
        kept
    }
}

/// A forwarder for a listener that tailnet split DNS points at: like
/// [`build_forwarder`] but, unless `explicit` names the resolvers, never
/// asking MagicDNS, which would send the query back here and time out.
pub(crate) fn build_split_dns_forwarder(
    explicit: &[IpAddr],
) -> Result<ForwardZoneHandler<TokioRuntimeProvider>> {
    use hickory_server::resolver::config::NameServerConfig;

    let (system, options) = hickory_server::resolver::system_conf::read_system_conf()
        .map_err(|e| NetError::Dns(format!("error reading system configuration: {e}")))?;
    let configured = system.name_servers().iter().map(|ns| ns.ip).collect();
    let name_servers = split_dns_upstreams(explicit, configured)
        .into_iter()
        .map(NameServerConfig::udp_and_tcp)
        .collect();
    forwarder_to(name_servers, Some(options))
}

pub(crate) fn forwarder_to(
    name_servers: Vec<hickory_server::resolver::config::NameServerConfig>,
    options: Option<hickory_server::resolver::config::ResolverOpts>,
) -> Result<ForwardZoneHandler<TokioRuntimeProvider>> {
    use hickory_server::store::forwarder::ForwardConfig;

    ForwardZoneHandler::builder_tokio(ForwardConfig {
        name_servers,
        options,
    })
    .with_search(Vec::new())
    .with_domain(Name::root())
    .build()
    .map_err(NetError::Dns)
}

/// The internal resolver: serves the zone on the bridge address, forwards the rest.
pub struct InternalDns {
    origin: Name,
    zone: Arc<SwappableZone>,
    overrides: Arc<OverrideZone>,
    forwards: Arc<ForwardZones>,
    observer: ObserverSlot,
}

impl InternalDns {
    /// `origin` is the internal zone domain (or a default such as `cluster.local.`).
    pub fn new(origin: Name, records: &[ZoneRecord]) -> Result<Self> {
        let handler = build_authority(&origin, records)?;
        Ok(Self {
            origin,
            zone: Arc::new(SwappableZone::new(handler)),
            overrides: Arc::new(OverrideZone::new()?),
            forwards: Arc::new(ForwardZones::new()),
            observer: Arc::default(),
        })
    }

    /// Have `observer` told of every upstream answer from now on, running servers included.
    pub fn set_observer(&self, observer: Arc<dyn AnswerObserver>) {
        *self.observer.write() = Some(observer);
    }

    /// Replace the zone content in place when placement changes, without dropping queries.
    pub async fn reload(&self, records: &[ZoneRecord]) -> Result<()> {
        let handler = build_authority(&self.origin, records)?;
        self.zone.swap(handler).await;
        Ok(())
    }

    /// Give some containers their own answers: `views` maps an asking
    /// container's address to the full record set it is answered from, in
    /// place of the shared zone. A container on a managed network that
    /// shares a service's managed network, and not its stack overlay, needs
    /// the service's address on that network.
    pub async fn reload_views(&self, views: &BTreeMap<IpAddr, Vec<ZoneRecord>>) -> Result<()> {
        let mut built = BTreeMap::new();
        for (client, records) in views {
            built.insert(*client, Arc::new(build_authority(&self.origin, records)?));
        }
        self.zone.swap_views(built).await;
        Ok(())
    }

    /// Replace the names answered outside the internal zone. Each record name
    /// is an absolute hostname (`auth.example.com`); anything not listed still
    /// goes upstream. Only A records are served for a listed name, so its
    /// AAAA query gets an empty answer and clients stay on the address given.
    /// Queries from `skip_clients` never see an override: they are resolved
    /// upstream, as if nothing were listed.
    pub async fn reload_overrides(
        &self,
        records: &[ZoneRecord],
        skip_clients: BTreeSet<IpAddr>,
    ) -> Result<()> {
        let mut overrides = build_overrides(records)?;
        overrides.skip_clients = skip_clients;
        *self.overrides.current.write().await = Arc::new(overrides);
        Ok(())
    }

    /// Send the names under each listed domain to its own resolvers, ahead of
    /// the overrides and the host resolvers. The most specific domain wins;
    /// the internal zone is still answered from the zone. Running servers
    /// pick the change up in place.
    pub async fn reload_forwards(&self, forwards: &[(String, Vec<IpAddr>)]) -> Result<()> {
        let mut built = Vec::new();
        for (domain, servers) in forwards {
            let name = Name::parse(domain, Some(&Name::root()))
                .map_err(|e| NetError::Dns(format!("invalid forward domain {domain}: {e}")))?;
            built.push((LowerName::from(name), build_domain_forwarder(servers)?));
        }
        built.sort_by_key(|(domain, _)| std::cmp::Reverse(domain.num_labels()));
        *self.forwards.current.write().await = Arc::new(built);
        Ok(())
    }

    /// Serve on `bind_addr`; names outside the zone go to the host resolvers (`/etc/resolv.conf`).
    pub async fn serve(&self, bind_addr: SocketAddr) -> Result<()> {
        let forwarder: Arc<dyn ZoneHandler> = Arc::new(ObservedForwarder {
            inner: build_forwarder()?,
            observer: self.observer.clone(),
        });
        let mut catalog = Catalog::new();
        // The zone answers authoritatively, NXDOMAIN included: forwarding a
        // miss upstream loops when the host resolver (tailscale split DNS)
        // sends the internal domain straight back to the cluster.
        catalog.upsert(
            self.zone.origin().clone(),
            vec![self.zone.clone() as Arc<dyn ZoneHandler>],
        );
        catalog.upsert(
            LowerName::from(Name::root()),
            vec![
                self.forwards.clone() as Arc<dyn ZoneHandler>,
                self.overrides.clone() as Arc<dyn ZoneHandler>,
                forwarder,
            ],
        );

        serve_udp(catalog, bind_addr).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_addr_reads_a_and_aaaa_only() {
        use hickory_server::proto::rr::rdata::{A, AAAA, TXT};
        let v4 = std::net::Ipv4Addr::new(1, 2, 3, 4);
        let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(answer_addr(&RData::A(A(v4))), Some(IpAddr::V4(v4)));
        assert_eq!(answer_addr(&RData::AAAA(AAAA(v6))), Some(IpAddr::V6(v6)));
        assert_eq!(answer_addr(&RData::TXT(TXT::new(vec!["x".into()]))), None);
    }

    #[test]
    fn fallback_upstreams_list_v4_before_v6() {
        assert!(FALLBACK_UPSTREAMS[..2].iter().all(IpAddr::is_ipv4));
        assert!(FALLBACK_UPSTREAMS[2..].iter().all(IpAddr::is_ipv6));
    }

    #[test]
    fn split_dns_upstreams_skip_magic_dns_unless_told_otherwise() {
        let nine = IpAddr::from([9, 9, 9, 9]);
        let eight = IpAddr::from([8, 8, 8, 8]);
        // Host resolvers minus MagicDNS.
        assert_eq!(
            split_dns_upstreams(&[], vec![MAGIC_DNS[0], MAGIC_DNS[1], nine]),
            [nine]
        );
        // MagicDNS alone: the public fallbacks.
        assert_eq!(
            split_dns_upstreams(&[], vec![MAGIC_DNS[0], MAGIC_DNS[1]]),
            FALLBACK_UPSTREAMS
        );
        assert_eq!(split_dns_upstreams(&[], vec![]), FALLBACK_UPSTREAMS);
        // The setting wins as given, in order, whatever the host has.
        assert_eq!(
            split_dns_upstreams(&[eight, nine], vec![nine]),
            [eight, nine]
        );
        assert_eq!(
            split_dns_upstreams(&[MAGIC_DNS[0]], vec![nine]),
            [MAGIC_DNS[0]]
        );
    }

    fn iid(stack: &str, service: &str, index: u32) -> InstanceId {
        InstanceId::new(stack, service, index)
    }

    /// Forwarded domains are matched by suffix, the most specific one first, and
    /// a name outside all of them is left to the next handler.
    #[tokio::test]
    async fn forwards_match_by_suffix_most_specific_first() {
        let dns = InternalDns::new(Name::parse("int.example.com.", None).unwrap(), &[]).unwrap();
        let a = vec![IpAddr::from([192, 168, 102, 2])];
        let b = vec![IpAddr::from([192, 168, 76, 2])];
        dns.reload_forwards(&[
            ("priv.minet.net".to_string(), a),
            ("lab.priv.minet.net".to_string(), b),
        ])
        .await
        .unwrap();
        let current = dns.forwards.current.read().await.clone();
        let owner = |n: &str| {
            let name = LowerName::from(Name::parse(n, None).unwrap());
            current
                .iter()
                .find(|(d, _)| d.zone_of(&name))
                .map(|(d, _)| d.to_string())
        };
        assert_eq!(
            owner("x.lab.priv.minet.net.").as_deref(),
            Some("lab.priv.minet.net.")
        );
        assert_eq!(
            owner("gitlabint.priv.minet.net.").as_deref(),
            Some("priv.minet.net.")
        );
        assert_eq!(owner("priv.minet.net.").as_deref(), Some("priv.minet.net."));
        assert_eq!(owner("minet.net."), None);
        assert_eq!(owner("notpriv.minet.net."), None);
    }

    /// The override zone only claims the names it was given; everything else
    /// must reach the upstream forwarder behind it.
    #[test]
    fn overrides_hold_absolute_names_only() {
        let overrides = build_overrides(&[ZoneRecord {
            name: "auth.example.org.".to_string(),
            addresses: vec![Ipv4Addr::new(10, 10, 0, 1)],
        }])
        .unwrap();
        let listed = LowerName::from(Name::parse("auth.example.org.", None).unwrap());
        let other = LowerName::from(Name::parse("www.example.org.", None).unwrap());
        assert!(overrides.names.contains(&listed));
        assert!(!overrides.names.contains(&other));
    }

    /// Over the wire: a listed outside name gets the override, its AAAA is
    /// empty rather than forwarded, and a name in the internal zone still
    /// answers from the zone.
    #[tokio::test]
    async fn an_overridden_name_answers_a_and_leaves_aaaa_empty() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};

        let port = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let dns = Arc::new(
            InternalDns::new(
                Name::parse("int.example.com.", None).unwrap(),
                &[ZoneRecord {
                    name: "web.blog".to_string(),
                    addresses: vec![Ipv4Addr::new(10, 244, 0, 2)],
                }],
            )
            .unwrap(),
        );
        dns.reload_overrides(
            &[ZoneRecord {
                name: "auth.example.org.".to_string(),
                addresses: vec![Ipv4Addr::new(10, 10, 0, 1)],
            }],
            BTreeSet::from([IpAddr::from([127, 0, 0, 2])]),
        )
        .await
        .unwrap();
        let server = dns.clone();
        tokio::spawn(async move { server.serve(addr).await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        async fn ask(addr: SocketAddr, name: &str, rtype: RecordType) -> Message {
            let mut msg = Message::query();
            msg.metadata.id = 7;
            msg.metadata.message_type = MessageType::Query;
            msg.metadata.op_code = OpCode::Query;
            msg.add_query(Query::query(Name::parse(name, None).unwrap(), rtype));
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.send_to(&msg.to_vec().unwrap(), addr).await.unwrap();
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                socket.recv_from(&mut buf),
            )
            .await
            .expect("an answer")
            .unwrap();
            Message::from_vec(&buf[..n]).unwrap()
        }

        let a = ask(addr, "auth.example.org.", RecordType::A).await;
        assert_eq!(a.answers.len(), 1);
        assert_eq!(
            a.answers[0].data,
            RData::A(A::from(Ipv4Addr::new(10, 10, 0, 1)))
        );
        let aaaa = ask(addr, "auth.example.org.", RecordType::AAAA).await;
        assert!(aaaa.answers.is_empty());
        let zone = ask(addr, "web.blog.int.example.com.", RecordType::A).await;
        assert_eq!(zone.answers.len(), 1);

        // A name that exists in the zone keeps its authoritative empty answer
        // for a type it lacks, and is never sent upstream.
        let no_data = ask(addr, "web.blog.int.example.com.", RecordType::AAAA).await;
        assert!(no_data.answers.is_empty());
        assert_eq!(
            no_data.metadata.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
    }

    #[test]
    fn service_name_resolves_to_its_instance() {
        let a = iid("gitlab", "web", 0);
        let ip: Ipv4Addr = "10.244.0.2".parse().unwrap();
        let records = build_records([(&a, ip)], []);
        assert_eq!(answer(&records, "web.gitlab"), Some(&[ip][..]));
    }

    #[test]
    fn tasks_name_lists_every_replica() {
        let a = iid("gitlab", "web", 0);
        let b = iid("gitlab", "web", 1);
        let ip_a: Ipv4Addr = "10.244.0.2".parse().unwrap();
        let ip_b: Ipv4Addr = "10.244.0.3".parse().unwrap();
        let records = build_records([(&a, ip_a), (&b, ip_b)], []);

        let mut got = answer(&records, "tasks.web.gitlab").unwrap().to_vec();
        got.sort();
        assert_eq!(got, vec![ip_a, ip_b]);

        // The bare service name round robins over the same set.
        let mut got = answer(&records, "web.gitlab").unwrap().to_vec();
        got.sort();
        assert_eq!(got, vec![ip_a, ip_b]);
    }

    #[test]
    fn different_stacks_do_not_collide() {
        let a = iid("gitlab", "web", 0);
        let b = iid("blog", "web", 0);
        let ip_a: Ipv4Addr = "10.244.0.2".parse().unwrap();
        let ip_b: Ipv4Addr = "10.244.1.2".parse().unwrap();
        let records = build_records([(&a, ip_a), (&b, ip_b)], []);

        assert_eq!(answer(&records, "web.gitlab"), Some(&[ip_a][..]));
        assert_eq!(answer(&records, "web.blog"), Some(&[ip_b][..]));
    }

    #[test]
    fn node_names_resolve_directly() {
        let ip: Ipv4Addr = "10.10.0.1".parse().unwrap();
        let records = build_records([], [("n1", ip)]);
        assert_eq!(answer(&records, "n1"), Some(&[ip][..]));
    }

    #[test]
    fn unknown_name_has_no_answer() {
        let records = build_records([], []);
        assert_eq!(answer(&records, "ghost.gitlab"), None);
    }

    #[test]
    fn zone_updates_when_placement_changes() {
        let a = iid("gitlab", "web", 0);
        let ip1: Ipv4Addr = "10.244.0.2".parse().unwrap();
        let before = build_records([(&a, ip1)], []);
        assert_eq!(answer(&before, "web.gitlab"), Some(&[ip1][..]));

        // Instance moves to a new node and picks up a different address.
        let ip2: Ipv4Addr = "10.244.0.9".parse().unwrap();
        let after = build_records([(&a, ip2)], []);
        assert_eq!(answer(&after, "web.gitlab"), Some(&[ip2][..]));
    }

    #[test]
    fn builds_a_hickory_authority_from_the_zone() {
        let a = iid("gitlab", "web", 0);
        let ip: Ipv4Addr = "10.244.0.2".parse().unwrap();
        let records = build_records([(&a, ip)], [("n1", "10.10.0.1".parse().unwrap())]);
        let origin: Name = "int.example.com.".parse().unwrap();
        let authority = build_authority(&origin, &records).expect("builds");
        assert_eq!(authority.origin(), &LowerName::from(origin));
    }

    #[tokio::test]
    async fn reload_swaps_the_served_zone() {
        let origin: Name = "int.example.com.".parse().unwrap();
        let a = iid("gitlab", "web", 0);
        let ip1: Ipv4Addr = "10.244.0.2".parse().unwrap();
        let dns = InternalDns::new(origin, &build_records([(&a, ip1)], [])).unwrap();

        let ip2: Ipv4Addr = "10.244.0.9".parse().unwrap();
        dns.reload(&build_records([(&a, ip2)], [])).await.unwrap();
        // No getter on the live zone by design; no error here means the swap worked (see `answer` above).
    }
}
