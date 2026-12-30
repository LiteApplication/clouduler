//! Daemon bootstrap. Subsystems get wired in here as later phases land.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::supervisor::Supervisor;
use anyhow::{anyhow, bail, Context, Result};
use cl_config::{ClusterConfig, FailoverConfig, Node, NodeRole};
use cl_raft::ids::node_id;
use cl_raft::liveness::{Fence, FenceAction, FenceState};
use cl_raft::node::{ClusterNode, Options};
use cl_raft::state::{Availability, NodeState, Request, Role};
use cl_sched::materialize::Materializer;
use cl_sched::Scheduler;
use cl_secret::ClusterKey;
use openraft::BasicNode;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use tracing::{debug, info, warn};

/// Process exit status for a node that was removed from the cluster (`EX_CONFIG`).
/// The systemd unit lists it in `RestartPreventExitStatus`; keep the two in step.
pub const REMOVED_EXIT_CODE: u8 = 78;

/// The error `run` returns when this node was removed while it was down.
#[derive(Debug)]
pub struct Removed;

impl std::fmt::Display for Removed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "removed from the cluster while down; local secrets wiped, re-provision to rejoin",
        )
    }
}

impl std::error::Error for Removed {}

/// How long to wait for dockerd at startup before carrying on without it.
/// Generous because this is a boot race: on a host bringing several machines
/// up at once, dockerd can take a minute to answer its own socket.
const DOCKER_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

pub async fn run(
    cfg: ClusterConfig,
    node_name: String,
    data_dir_override: Option<PathBuf>,
    config_path: PathBuf,
) -> Result<()> {
    // Before anything slow: a stop from the service manager that lands while
    // we are still starting is held until startup is done, not left to kill
    // the process with half of it set up.
    let mut signals = crate::systemd::Signals::install().context("installing signal handlers")?;

    // Claimed before anything else so a restart never leaves the proxy ports
    // refusing connections while raft and the rest come up.
    let (published, activated): (Vec<_>, Vec<_>) = crate::systemd::take_listen_fds()
        .into_iter()
        .partition(|socket| crate::published_sockets::is_published(&socket.name));
    for socket in published {
        crate::published_sockets::adopt(&socket.name, socket.fd);
    }
    crate::proxy::prebind(
        &cfg,
        &node_name,
        activated
            .into_iter()
            .map(|socket| std::net::TcpListener::from(socket.fd))
            .filter(|l| l.local_addr().is_ok() && l.set_nonblocking(true).is_ok())
            .collect(),
    );
    // Before the first published port is bound, or systemd would not keep it.
    if std::env::var_os("NOTIFY_SOCKET").is_some() {
        if let Err(e) = cl_init::systemd::ensure_fd_store() {
            warn!(error = %e, "published ports will close during a daemon restart");
        }
    }

    let Some(node) = cfg.node(&node_name) else {
        bail!(
            "node {node_name} is not declared in the config (known: {})",
            cfg.nodes.keys().cloned().collect::<Vec<_>>().join(", ")
        );
    };

    // The config is where the data dir belongs, so the web ui can move it. The
    // flag stays as an override for running a second daemon out of the way.
    let data_dir = data_dir_override.unwrap_or_else(|| node.data_dir(&cfg).to_path_buf());

    // Before anything slow: a new binary that keeps dying here is swapped for
    // the one it replaced, and this process exits so that one is started.
    let update_dir = self_update_artifact_path(&data_dir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.clone());
    let probation = match cl_update::rollback::on_boot(&update_dir, unix_now() as i64) {
        cl_update::rollback::Boot::RolledBack(reason) => {
            tracing::error!(%reason, "rolled back to the previous binary");
            // The older binary may not know what to do with these sockets, and
            // could not bind their ports while systemd holds them.
            crate::published_sockets::release_unless(|_| false);
            bail!("rolled back to the previous binary: {reason}");
        }
        cl_update::rollback::Boot::Confirming => true,
        cl_update::rollback::Boot::Normal => false,
    };
    let rolled_back = cl_update::rollback::take_note(&update_dir);
    if let Some(reason) = &rolled_back {
        warn!(%reason, "the last update was rolled back, this is the previous version");
    }

    // A configuration reset to a git commit is finished before raft is opened: the node stopped
    // for it, and this is the restart. It exits again so the release it installed is the one that
    // starts.
    if crate::reset::apply_pending(
        &data_dir,
        &config_path,
        &self_update_artifact_path(&data_dir),
    )
    .await?
    {
        return Ok(());
    }

    let rpc_addr = cfg
        .rpc_addr(node)
        .context("node has no address on the cluster network")?;

    info!(
        cluster = %cfg.cluster.name,
        node = %node_name,
        role = %node.role,
        rpc = %rpc_addr,
        drives = node.drives.len(),
        "starting"
    );

    // Every overlay bridge needs `ethtool -K <bridge> tx off` once a container
    // lands on it (see `cl_net::vxlan::disable_tx_checksum_offload`), or its real
    // traffic is silently dropped for want of a checksum the host never fills in.
    // Checked once, loudly, at startup, since that failure has no error to grep
    // for.
    if !cl_net::ethtool_available() {
        warn!(
            "ethtool is not on PATH - overlay networks will come up but every container on one \
             will silently drop real request/response traffic; install ethtool before running \
             any stack with its own network"
        );
    }

    bail_if_removed(&cfg, node, &node_name, &data_dir).await?;

    // Anyone in the `clouduler` group can operate the cluster from the cli, like
    // root (see permissions: it is just file ownership, not a second auth
    // mechanism). Run before the key files are loaded so a freshly chowned key is
    // what the rest of startup sees.
    cl_init::permissions::ensure(&data_dir, &config_path);
    // Key files were created 0640 until 0.26.
    cl_config::legacy_cleanup!(through = "0.26", {
        tighten_key_files(&cfg);
    });

    // `ClusterKey` is deliberately not `Clone` (see its doc comment), so it is
    // wrapped in an `Arc` the moment it is loaded: every subsystem that needs
    // it shares the one allocation instead of each holding its own copy.
    let key = load_cluster_key(&cfg, node).map(Arc::new);
    if key.is_none() {
        // Raft rpc is authenticated with the cluster key, so without one this
        // node refuses every peer and cannot reach any of them. It is not
        // fatal because the key can still be installed while we run.
        warn!(
            path = %cfg.secrets.key_file.display(),
            "no cluster key: this node cannot authenticate to its peers until one is installed (re-run `clouduler init --force --join ...` or copy the file here)"
        );
    }
    let node_keypair = load_node_keypair(&cfg);
    let node_pubkey = node_keypair
        .as_ref()
        .map(cl_secret::NodeKeypair::public_key_encoded);

    // Broadcast the cluster config and key to every subsystem that needs a cheap,
    // always-current read instead of a boot snapshot. `config_tx` is fed by
    // `watch_cluster_config`; `key_tx` by `cl-api`'s in-process key delivery
    // (`spawn_unwrap_own_key`, the manual upload route), so a node started with
    // no key picks one up live.
    let (config_tx, config_rx) = tokio::sync::watch::channel(Arc::new(cfg.clone()));
    let (key_tx, key_rx) = tokio::sync::watch::channel(key.clone());
    // Kept for SIGHUP, which re-reads the key file; `key_tx` itself goes to the api.
    let reload_key_tx = key_tx.clone();
    let key_file = cfg.secrets.key_file.clone();
    // Tells `watch_cluster_config` to rebroadcast the replicated config and
    // rewrite the local file, on SIGHUP.
    let reload_config = Arc::new(tokio::sync::Notify::new());

    let cluster = ClusterNode::start(Options {
        name: node_name.clone(),
        id: node.id,
        rpc_addr,
        data_dir: data_dir.join("raft"),
        cluster_name: cfg.cluster.name.clone(),
        keys: key_rx.clone(),
    })
    .await?;

    let cluster = Arc::new(cluster);
    form_cluster(&cfg, &node_name, &cluster).await?;

    let failover = cfg.failover.clone();
    let mut background = Supervisor::new();
    background.spawn(
        "failure-detector",
        cluster
            .clone()
            .run_failure_detector(failover.probe_interval, failover.node_timeout),
    );

    // Re-checked whenever the replicated config changes, and against the
    // longest per-service `stop_grace_period` as well as the default.
    background.spawn(
        "warn-fence-margin",
        warn_fence_margin(cluster.clone(), config_rx.clone()),
    );

    // Closed to begin with unless this is a quick restart: see `Fence::new`
    // and `Fence::resume`. The scheduler's first sweep lands about a second
    // into the process, long before raft has caught up, and until then this
    // node's idea of what runs here is whatever was true when it died.
    let stamp_path = crate::quorum_stamp::path(&data_dir);
    let fence = match crate::quorum_stamp::recent_age(
        crate::quorum_stamp::read(&stamp_path),
        crate::quorum_stamp::unix_now(),
        failover.node_timeout,
    ) {
        Some(age) => {
            info!(
                ?age,
                "restarted soon after last having a quorum, holding containers as they are"
            );
            Fence::resume(Instant::now(), age)
        }
        None => Fence::new(),
    };
    let fenced = Arc::new(AtomicU8::new(fence.state().as_u8()));
    // Separate from `fenced`, which starts `Closed` only as a default, not
    // because quorum was checked and found missing. The scheduler must tell those
    // apart (see the gate closure below), or its first sweep, which can land
    // before `run_fence`'s first tick, would stop every container this node owns
    // only to restart them a sweep later.
    let observed = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(tokio::sync::Notify::new());
    background.spawn(
        "fence",
        run_fence(
            cluster.clone(),
            failover.clone(),
            fence,
            stamp_path,
            fenced.clone(),
            observed.clone(),
            wake.clone(),
        ),
    );

    // The api comes up before docker does, and picks the client up whenever it
    // lands. A node whose dockerd is slow or absent still has to be reachable,
    // since the web ui is where someone would go to find out why.
    let docker = cl_docker::DockerHandle::default();
    let pulling: cl_sched::PullTracker = Arc::default();
    let step_errors: cl_sched::StepErrors = Arc::default();
    let link_health = cl_sched::LinkHealth::new();
    // Progress of an in-progress migration's volume sync, shared with the api
    // like `pulling`. (Redeploy and update steps are replicated instead: see
    // `ClusterState::instance_updates`.)
    let migration_sync: cl_drive::MigrationSyncTracker = Arc::default();
    // Which instance each outgoing move has down: the scheduler keeps the queued ones running
    // and the api labels them.
    let transfer_gate = Arc::new(cl_drive::TransferGate::default());

    // Fires the same clean shutdown as `ctrl_c()`, so the self-update restart
    // route can trigger it after swapping in a new binary.
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(());
    let rollback_shutdown = shutdown_tx.clone();
    let reset_shutdown = shutdown_tx.clone();

    // Shared by the api's cross-node forwarding and self-update's peer calls.
    // Accepts invalid certs: peers are authenticated by an HMAC header, not TLS
    // trust, since every certificate is self signed until ACME issues one and
    // there is no shared CA. No read timeout, since log and event follows are
    // legitimately idle; a connect timeout keeps a dead peer from hanging a call.
    let internal_http = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .danger_accept_invalid_certs(true)
        .build()
        .context("building the internal node-to-node http client")?;

    // Every connection this host opens to a container goes through this: a
    // container another node runs is out of the host's reach over the
    // overlay (every node's bridge holds the same anycast gateway), so the
    // proxy and the expose forwarders reach it through that node's relay.
    let relay = crate::relay::start(&cfg, &node_name, &cluster, key_rx.clone());

    // Started before the api so it can hand out `proxy.health` from the moment it
    // comes up.
    let nudges = cl_api::Nudges::default();
    let proxy = crate::proxy::start(crate::proxy::StartProxyArgs {
        cfg: &cfg,
        node: &node_name,
        cluster: &cluster,
        data_dir: &data_dir,
        config_rx: config_rx.clone(),
        key_rx: key_rx.clone(),
        dialer: relay.dialer.clone(),
        nudges: nudges.clone(),
    });

    let (api, api_state) = start_api(StartApiArgs {
        cfg: &cfg,
        node,
        node_name: &node_name,
        config_path: &config_path,
        cluster: &cluster,
        data_dir: &data_dir,
        docker: docker.clone(),
        pulling: pulling.clone(),
        step_errors: step_errors.clone(),
        link_health: link_health.clone(),
        migration_sync: migration_sync.clone(),
        transfer_gate: transfer_gate.clone(),
        key: key.clone(),
        key_tx,
        shutdown: shutdown_tx,
        http: internal_http.clone(),
        node_keypair,
        proxy_health: proxy.health.clone(),
        nudges: nudges.clone(),
        proxy_routes: proxy.routes.clone(),
    })
    .await;

    if let Some(state) = &api_state {
        cl_api::alerts::producers::spawn_self_update_report(
            state.clone(),
            update_dir.clone(),
            probation,
            rolled_back,
        );
    }

    let drives = crate::drives::start(
        &cfg,
        &node_name,
        &cluster,
        config_rx.clone(),
        key_rx.clone(),
        docker.clone(),
    );

    // Containers resolve each other through this, so it comes up alongside the
    // overlay rather than waiting for anything to be scheduled.
    let wan = crate::wan::WanFirewall::new();
    let internal_dns = crate::internal_dns::start(&cfg, &cluster, &node_name, wan.clone());
    let client_dns = crate::client_dns::start(&cfg, &cluster, &node_name);
    let exposed = crate::expose::start(&cfg, &cluster, &node_name, relay.dialer.clone());

    // Worth waiting for: on a node that has just booted, dockerd is often a
    // second or two behind us, and a node that gave up on docker for the life
    // of the process would vote but run nothing until someone restarted it.
    crate::systemd::extend_timeout(DOCKER_WAIT + Duration::from_secs(30));
    docker.set(connect_docker().await).await;
    // Keeps retrying afterwards, so a node whose dockerd was late or is later
    // bounced gets a working `Docker` handle again without a restart. Every
    // subsystem holds the same handle, so this is the one place that has to
    // notice.
    {
        let docker = docker.clone();
        background.spawn_restarting("docker-reconnect", move || {
            run_docker_reconnect(docker.clone())
        });
    }
    // Tells the leader when this node's engine is gone, so one that stays gone is failed over
    // like a node that stopped answering.
    {
        let docker = docker.clone();
        let cluster = cluster.clone();
        let node_name = node_name.clone();
        background.spawn_restarting("docker-health-report", move || {
            run_docker_health_report(node_name.clone(), cluster.clone(), docker.clone())
        });
    }

    let materializer = Materializer::new(&data_dir, key_rx.clone());
    let docker_api = crate::docker_api::start(
        materializer.docker_api_socket().to_path_buf(),
        crate::docker_api::ClusterBackend {
            docker: docker.clone(),
            node_name: node_name.clone(),
            cluster: cluster.clone(),
            config: config_rx.clone(),
            key: key_rx.clone(),
            http: internal_http.clone(),
        },
    );
    let moving = transfer_gate.clone();
    let starting = transfer_gate.clone();
    let scheduler = Scheduler::new(
        node_name.clone(),
        cluster.clone(),
        docker.clone(),
        materializer,
        cfg.clone(),
        pulling.clone(),
    )
    .with_link_health(link_health.clone())
    .with_step_errors(step_errors.clone())
    .with_zone(cl_net::dns::zone_origin(&cfg))
    .with_wake(wake)
    .with_moves(
        Arc::new(move |id| moving.holds(id)),
        Arc::new(move |id: &cl_raft::ids::InstanceId| {
            starting
                .start_guard(id)
                .map(|guard| Box::new(guard) as Box<dyn std::any::Any + Send + Sync>)
        }),
    );
    let gate = fenced.clone();
    let gate_observed = observed.clone();
    background.spawn(
        "scheduler",
        scheduler.run(move || {
            gate_observed
                .load(Ordering::Relaxed)
                .then(|| FenceState::from_u8(gate.load(Ordering::Relaxed)))
        }),
    );

    background.spawn(
        "internal-address-placeholder",
        crate::internal_address::run(node_name.clone(), cluster.clone(), cfg.clone()),
    );

    // Built before the scheduler needs it, but idempotent and on a loop, so
    // ordering against a stack deploy does not matter.
    let overlay = crate::overlay::start(&cfg, &node_name, &cluster, docker.clone());
    let wan_sources = crate::wan::start(wan.clone(), cluster.clone(), docker.clone(), cfg.clone());
    let egress = crate::egress::start(&cfg, &node_name, &cluster, docker.clone(), wan);

    let container_net = crate::container_net::start(&cfg, &node_name, &cluster);
    let net_access = crate::netaccess::start(&cfg, &node_name, &cluster);
    let managed_net = crate::managed::start(&cfg, &node_name, &cluster);

    let self_update = start_self_update(
        &cfg,
        &node_name,
        &cluster,
        &data_dir,
        internal_http.clone(),
        key_rx.clone(),
        config_rx.clone(),
    )
    .await;

    if probation {
        background.spawn(
            "rollback-watch",
            cl_update::rollback::watch(
                cluster.clone(),
                node_name.clone(),
                update_dir.clone(),
                rollback_shutdown,
                || unix_now() as i64,
            ),
        );
    }

    // The api records a move; this carries it out. It needs a docker to stop the
    // container and a registry to find the volume, so a node missing either runs
    // no migrations, which is correct: it can hold no volume to move.
    let migrations = crate::migration::start(
        config_rx.clone(),
        &node_name,
        &cluster,
        docker.clone(),
        drives.registry(),
        migration_sync.clone(),
        key_rx.clone(),
        transfer_gate,
    );

    background.spawn(
        "watch-cluster-config",
        watch_cluster_config(
            cluster.clone(),
            config_path.clone(),
            failover.probe_interval,
            config_tx,
            reload_config.clone(),
        ),
    );

    let cfg_for_restore = cfg.clone();
    background.spawn(
        "watch-leadership",
        watch_leadership(cfg, config_path, cluster.clone(), failover.probe_interval),
    );
    cl_api::node_metrics::spawn();
    let (gpus_tx, gpus_rx) = tokio::sync::watch::channel(None);
    background.spawn("gpu", crate::gpu::run(docker.clone(), gpus_tx));
    background.spawn(
        "report-self",
        report_self(
            node_name.clone(),
            cluster.clone(),
            node_pubkey,
            gpus_rx,
            docker.clone(),
            data_dir.clone(),
        ),
    );
    {
        let cluster = cluster.clone();
        let interval = failover.probe_interval;
        background.spawn_restarting("reap-removed-nodes", move || {
            reap_removed_nodes(cluster.clone(), interval)
        });
    }
    background.spawn(
        "watch-git-backup",
        watch_git_backup(
            cluster.clone(),
            config_rx.clone(),
            key_rx.clone(),
            data_dir.clone(),
            api_state.clone(),
        ),
    );

    // restic is opt-in - only worth warning about if something actually
    // depends on it, unlike ethtool (which every overlay network needs).
    if cluster
        .read(|s| s.restic_targets.values().any(|t| t.enabled))
        .await
        && !cl_restic::dependency::restic_available()
    {
        warn!("restic is not on PATH but at least one backup target is enabled - scheduled backups will fail until it is installed");
    }
    let backup_due_checker = crate::backup_runner::start_due_checker(cluster.clone());
    background.spawn(
        "job-runner",
        crate::job_runner::run(cluster.clone(), docker.clone(), node_name.clone()),
    );
    background.spawn(
        "log-alerts",
        crate::log_alerts::run(cluster.clone(), docker.clone(), node_name.clone()),
    );
    background.spawn(
        "log-ship",
        crate::log_ship::run(
            cluster.clone(),
            docker.clone(),
            node_name.clone(),
            config_rx.clone(),
            key_rx.clone(),
        ),
    );
    let backup_runner = crate::backup_runner::start_runner(
        cluster.clone(),
        node_name.clone(),
        drives.registry(),
        docker.clone(),
        key_rx.clone(),
        data_dir.clone(),
    );
    let terraform_runner = crate::terraform_runner::start(crate::terraform_runner::StartArgs {
        cluster: cluster.clone(),
        node_name: node_name.clone(),
        docker: docker.clone(),
        key_rx: key_rx.clone(),
        config_rx: config_rx.clone(),
        data_dir: data_dir.clone(),
        nudge: nudges.terraform.clone(),
        api: api_state.clone(),
    });
    let restore_watcher = crate::backup_restore::start_restore_watcher(
        cfg_for_restore,
        cluster.clone(),
        node_name.clone(),
    );

    let reset_watcher =
        crate::reset::start_watcher(cluster.clone(), data_dir.clone(), reset_shutdown);

    let watchdog = crate::systemd::spawn_watchdog();
    crate::systemd::ready(&format!("node {node_name} running"));

    loop {
        tokio::select! {
            request = signals.next() => match request {
                crate::systemd::Request::Stop => break,
                crate::systemd::Request::Reload => {
                    crate::systemd::reloading();
                    info!("reloading");
                    reload_cluster_key(&key_file, &reload_key_tx);
                    reload_config.notify_one();
                    crate::systemd::ready(&format!("node {node_name} running"));
                }
            },
            _ = shutdown_rx.changed() => break,
        }
    }
    crate::systemd::stopping();
    info!("shutting down");
    // Before anything is torn down: the transfer needs the overlay, the
    // drive transport and raft all still up.
    if let Some(kind) = crate::systemd::host_shutdown().await {
        let budget = config_rx.borrow().failover.shutdown_push_timeout;
        prepare_for_host_shutdown(&cluster, &drives, budget, kind).await;
    }
    if let Some(watchdog) = watchdog {
        watchdog.abort();
    }
    background.abort_all();
    backup_due_checker.abort();
    backup_runner.abort();
    terraform_runner.abort();
    restore_watcher.abort();
    reset_watcher.abort();
    docker_api.abort();
    if let Some((orchestrator, worker)) = self_update {
        orchestrator.abort();
        worker.abort();
    }
    if let Some(api) = api {
        api.abort();
    }
    migrations.abort();
    overlay.abort();
    egress.abort();
    container_net.abort();
    net_access.abort();
    managed_net.abort();
    wan_sources.abort();
    if let Some(internal_dns) = internal_dns {
        internal_dns.abort();
    }
    if let Some(client_dns) = client_dns {
        client_dns.abort();
    }
    exposed.abort();
    if cl_update::rollback::has_note(&update_dir) {
        // Going back to an older binary: see the rollback at startup.
        crate::published_sockets::release_unless(|_| false);
    }
    // Stops serving the other nodes and refreshing the table. The proxy,
    // which keeps answering below, still dials through the last table.
    relay.abort();
    // Before the raft shutdown, so the mounts are gone while the runtime that
    // serves their requests is still alive.
    timed_step("drives", DRIVES_SHUTDOWN_TIMEOUT, drives.shutdown()).await;
    let stopped = timed_step("cluster", CLUSTER_SHUTDOWN_TIMEOUT, cluster.shutdown())
        .await
        .unwrap_or(Ok(()));
    // Last, so the proxy keeps answering for as long as the process lives: the
    // port is only free for the next start once we exit anyway.
    timed_step("proxy", PROXY_SHUTDOWN_TIMEOUT, proxy.shutdown()).await;
    stopped?;
    Ok(())
}

/// Per-step budgets for the teardown above. Their sum plus the host-shutdown
/// push must stay under the unit's `TimeoutStopSec` (90, see cl-init's
/// systemd unit), or systemd SIGKILLs the daemon mid-step.
const DRIVES_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const CLUSTER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);
const PROXY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Run one shutdown step for at most `limit`, logging how long it took, so a
/// slow step is named in the journal and cannot block the ones after it.
/// `None` when it timed out.
async fn timed_step<T>(
    step: &str,
    limit: Duration,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let started = std::time::Instant::now();
    match tokio::time::timeout(limit, work).await {
        Ok(value) => {
            info!(
                step,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "shutdown step done"
            );
            Some(value)
        }
        Err(_) => {
            warn!(
                step,
                limit_secs = limit.as_secs(),
                "shutdown step timed out, carrying on"
            );
            None
        }
    }
}

/// How long a leader waits for another node to take over before it carries on
/// with the shutdown anyway. Followers notice a silent leader within an
/// election timeout (1.5 to 3 seconds); the rest is slack.
const STEP_DOWN_WAIT: Duration = Duration::from_secs(20);

/// The host is rebooting or powering off. First give up leadership, so the
/// cluster elects a new leader now rather than after noticing a dead one and
/// the pushes below are recorded by a leader that stays up. Then get this
/// node's volumes onto at least one other node, most important stack first,
/// within `budget` (`failover.shutdown_push_timeout`; zero skips the push).
async fn prepare_for_host_shutdown(
    cluster: &Arc<ClusterNode>,
    drives: &crate::drives::Drives,
    budget: Duration,
    kind: crate::systemd::HostShutdown,
) {
    info!(%kind, "host is going down");
    if cluster.is_leader() {
        crate::systemd::extend_timeout(STEP_DOWN_WAIT + Duration::from_secs(30));
        if cluster.step_down(STEP_DOWN_WAIT).await {
            info!("gave up cluster leadership");
        } else {
            warn!("could not hand cluster leadership over, shutting down as leader");
        }
    }
    if budget.is_zero() {
        return;
    }
    info!("pushing volumes to other nodes");
    // The unit's own stop timeout is far shorter; keep extending it for as
    // long as the push is making use of the time.
    // Aborted right after the drain below, so it needs no supervisor.
    let extend = tokio::spawn(async {
        let mut ticker = tokio::time::interval(Duration::from_secs(20));
        loop {
            ticker.tick().await;
            crate::systemd::extend_timeout(Duration::from_secs(60));
        }
    });
    crate::systemd::status("pushing volumes to other nodes before the host goes down");
    let report = drives.drain(budget).await;
    extend.abort();
    let Some(report) = report else { return };
    info!(
        replicated = report.replicated.len(),
        failed = report.failed.len(),
        unreached = report.unreached.len(),
        "volume push before shutdown finished"
    );
    for volume in &report.failed {
        warn!(%volume, "no other node took this volume before shutdown");
    }
    for volume in &report.unreached {
        warn!(%volume, "ran out of time before pushing this volume");
    }
}

/// Every node listens; a node that is not the leader answers with a redirect to
/// the one that is. That is simpler than starting and stopping a listener on
/// every election, and it means someone who bookmarked a node still gets in.
struct StartApiArgs<'a> {
    cfg: &'a ClusterConfig,
    node: &'a Node,
    node_name: &'a str,
    config_path: &'a Path,
    cluster: &'a Arc<ClusterNode>,
    data_dir: &'a Path,
    docker: cl_docker::DockerHandle,
    pulling: cl_sched::PullTracker,
    step_errors: cl_sched::StepErrors,
    link_health: cl_sched::LinkHealth,
    migration_sync: cl_drive::MigrationSyncTracker,
    transfer_gate: Arc<cl_drive::TransferGate>,
    key: Option<Arc<ClusterKey>>,
    key_tx: tokio::sync::watch::Sender<Option<Arc<ClusterKey>>>,
    shutdown: tokio::sync::watch::Sender<()>,
    http: reqwest::Client,
    node_keypair: Option<cl_secret::NodeKeypair>,
    proxy_health: cl_proxy::HealthTable,
    nudges: cl_api::Nudges,
    proxy_routes: cl_proxy::SharedRoutes,
}

/// Returns the serve task alongside a clone of the `AppState` it built, so
/// `watch_git_backup` can pull through the same reconcile path a webhook
/// uses instead of duplicating it - see that function's doc comment.
async fn start_api(
    args: StartApiArgs<'_>,
) -> (
    Option<tokio::task::JoinHandle<()>>,
    Option<cl_api::AppState>,
) {
    let StartApiArgs {
        cfg,
        node: _node,
        node_name,
        config_path,
        cluster,
        data_dir,
        docker,
        pulling,
        step_errors,
        link_health,
        migration_sync,
        transfer_gate,
        key,
        key_tx,
        shutdown,
        http,
        node_keypair,
        proxy_health,
        nudges,
        proxy_routes,
    } = args;
    // The issued certificate when there is one, and a self signed one until
    // then, so the ui is reachable on a brand new cluster. Browsers complain
    // about the fallback, which is correct: it is not trusted.
    let fqdn = cfg.web_fqdn();
    let (cert_pem, key_pem) = match cluster.read(|s| s.certificates.get(&fqdn).cloned()).await {
        Some(stored) => (stored.chain_pem.clone(), stored.key_pem.clone()),
        None => match rcgen::generate_simple_self_signed(vec![fqdn.clone()]) {
            Ok(cert) => {
                warn!(%fqdn, "serving the ui with a self signed certificate");
                (cert.cert.pem(), cert.signing_key.serialize_pem())
            }
            Err(e) => {
                warn!(error = %e, "cannot generate a certificate, the api will not start");
                return (None, None);
            }
        },
    };

    let listen_addr = SocketAddr::from(([0, 0, 0, 0], cfg.web.port));
    // Loopback only: this listener has no TLS, and the proxy that talks to it
    // runs on this same machine.
    let plain_listen_addr = cfg
        .web
        .through_proxy
        .then(|| SocketAddr::from(([127, 0, 0, 1], cfg.web.backend_port)));
    let options = cl_api::ApiServerOptions {
        cluster: cluster.clone(),
        docker,
        pulling,
        step_errors,
        link_health,
        migration_sync,
        transfer_gate,
        node_name: node_name.to_string(),
        config_path: config_path.to_path_buf(),
        cluster_config: cfg.clone(),
        key_path: cfg.secrets.key_file.clone(),
        key,
        key_tx,
        tls_cert_pem: cert_pem.into_bytes(),
        tls_key_pem: key_pem.into_bytes(),
        listen_addr,
        plain_listen_addr,
        self_update_artifact_path: self_update_artifact_path(data_dir),
        data_dir: data_dir.to_path_buf(),
        shutdown,
        http,
        node_keypair,
        proxy_health,
        nudges,
        proxy_routes,
    };

    let server = match cl_api::ApiServer::new(options).await {
        Ok(server) => server,
        Err(e) => {
            warn!(error = %e, "cannot build the api");
            return (None, None);
        }
    };
    let state = server.state();

    info!(%listen_addr, url = %format!("https://{fqdn}:{}", cfg.web.port), "web ui listening");
    let handle = tokio::spawn(async move {
        if let Err(e) = server.serve().await {
            // Port 443 needs root, and that is the usual reason this fails.
            warn!(error = %e, "api server stopped");
        }
    });
    (Some(handle), Some(state))
}

fn self_update_artifact_path(data_dir: &Path) -> PathBuf {
    data_dir.join("self-update").join("artifact")
}

/// Wire up the leader-gated orchestrator and per-node worker for GitHub-release
/// self-update. Both hold a live `key_rx`, so a node started with no cluster key
/// gets self-update once one is delivered. No docker connection needed:
/// downloading a prebuilt binary and swapping it in are filesystem operations.
async fn start_self_update(
    cfg: &ClusterConfig,
    node_name: &str,
    cluster: &Arc<ClusterNode>,
    data_dir: &Path,
    http: reqwest::Client,
    key_rx: tokio::sync::watch::Receiver<Option<Arc<ClusterKey>>>,
    config_rx: tokio::sync::watch::Receiver<Arc<ClusterConfig>>,
) -> Option<(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>)> {
    cfg.node(node_name)?;

    let artifact_path = self_update_artifact_path(data_dir);
    if let Some(parent) = artifact_path.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            warn!(error = %e, dir = %parent.display(), "cannot create the self-update directory");
        }
    }

    let orchestrator = cl_update::orchestrator::Orchestrator {
        cluster: cluster.clone(),
        http: http.clone(),
        cluster_config: cfg.clone(),
        cluster_key: key_rx.clone(),
        config_rx,
    };
    let worker = cl_update::worker::Worker {
        node_name: node_name.to_string(),
        cluster: cluster.clone(),
        cluster_key: key_rx,
        http,
        cluster_config: cfg.clone(),
        artifact_path,
        data_dir: data_dir.to_path_buf(),
    };

    Some((tokio::spawn(orchestrator.run()), tokio::spawn(worker.run())))
}

/// Keep `docker` pointed at a live client for as long as the process runs. The
/// initial connect in `run` waits `DOCKER_WAIT` and gives up; this keeps trying,
/// so a node whose dockerd was late or is later restarted gets a client again.
/// bollard reconnects its socket per call once it has one, so steady state is a
/// cheap ping.
async fn run_docker_reconnect(docker: cl_docker::DockerHandle) {
    const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
    let mut ticker = tokio::time::interval(RETRY_INTERVAL);
    loop {
        ticker.tick().await;
        let alive = match docker.get().await {
            Some(client) => client.ping().await.is_ok(),
            None => false,
        };
        if alive {
            continue;
        }
        match cl_docker::Docker::connect() {
            Ok(client) => match client.ping().await {
                Ok(()) => {
                    let had_one = docker.is_connected().await;
                    docker.set(Some(client)).await;
                    if !had_one {
                        info!("docker connected");
                    }
                }
                Err(_) => docker.set(None).await,
            },
            Err(_) => docker.set(None).await,
        }
    }
}

/// Mirrors whether this node's docker is connected into the replicated state
/// (`ClusterState::docker_down`), writing only when the two disagree.
async fn run_docker_health_report(
    node_name: String,
    cluster: Arc<ClusterNode>,
    docker: cl_docker::DockerHandle,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    loop {
        ticker.tick().await;
        let down = !docker.is_connected().await;
        let state = cluster.snapshot().await;
        if !state.nodes.contains_key(&node_name) || state.docker_down.contains(&node_name) == down {
            continue;
        }
        drop(state);
        if down {
            warn!("docker is down on this node");
        } else {
            info!("docker is back on this node");
        }
        if let Err(e) = cluster
            .submit(Request::SetDockerDown {
                node: node_name.clone(),
                down,
            })
            .await
        {
            warn!(error = %e, "could not record the docker state");
        }
    }
}

/// Connect to docker, waiting for it to come up. A node rebooting with the
/// cluster often loses the dockerd start race by a second or two; giving up for
/// the life of the process would leave it voting but idle.
async fn connect_docker() -> Option<cl_docker::Docker> {
    let deadline = Instant::now() + DOCKER_WAIT;
    let mut last = None;
    while Instant::now() < deadline {
        match cl_docker::Docker::connect() {
            Ok(docker) => match docker.ping().await {
                Ok(()) => return Some(docker),
                Err(e) => last = Some(e.to_string()),
            },
            Err(e) => last = Some(e.to_string()),
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    warn!(waited = ?DOCKER_WAIT, error = ?last, "docker never answered");
    None
}

/// Key files written by older versions are 0640; they must be owner-only now.
/// Tighten them rather than refuse to start, logging once per file changed.
fn tighten_key_files(cfg: &ClusterConfig) {
    for path in [&cfg.secrets.key_file, &cfg.secrets.node_key_file] {
        match cl_secret::tighten_key_file(path) {
            Ok(true) => info!(path = %path.display(), "tightened key file permissions to 0600"),
            Ok(false) => {}
            Err(e) => {
                warn!(path = %path.display(), error = %e, "could not tighten key file permissions")
            }
        }
    }
}

/// A node without a key is not an error: it replicates sealed secrets like any
/// other state and simply cannot run containers that need them. That is the
/// intended setup for a worker you do not want holding the keys to everything.
pub fn load_cluster_key(cfg: &ClusterConfig, node: &Node) -> Option<ClusterKey> {
    let path = &cfg.secrets.key_file;

    match ClusterKey::load_or_create(path, node.generates_secret_key(cfg)) {
        Ok((key, created)) => {
            if created {
                // The one moment to tell them, since it is never printed again.
                warn!(
                    path = %path.display(),
                    fingerprint = %key.fingerprint(),
                    "generated a new cluster key, back this file up. Without it every stored secret is unrecoverable"
                );
            } else {
                info!(fingerprint = %key.fingerprint(), "cluster key loaded");
            }
            Some(key)
        }
        Err(cl_secret::SecretError::NoKey) => {
            info!(
                path = %path.display(),
                "no cluster key on this node, secrets cannot be decrypted here"
            );
            None
        }
        Err(e) => {
            warn!(error = %e, "cannot use the cluster key, secrets will not be available");
            None
        }
    }
}

/// Load this node's own asymmetric keypair, creating it on first launch. Every
/// node has one, unlike the cluster key: it lets another node wrap a copy of the
/// cluster key for this one without plaintext on the wire. Not fatal on failure:
/// the node just never receives an automatic key delivery.
pub fn load_node_keypair(cfg: &ClusterConfig) -> Option<cl_secret::NodeKeypair> {
    let path = &cfg.secrets.node_key_file;
    match cl_secret::NodeKeypair::load_or_create(path) {
        Ok((keypair, created)) => {
            if created {
                info!(path = %path.display(), public = %keypair.public_key_encoded(), "generated this node's keypair");
            }
            Some(keypair)
        }
        Err(e) => {
            warn!(error = %e, "cannot use this node's keypair, automatic key delivery will not work");
            None
        }
    }
}

/// Stop this node's containers once it has been without a quorum for longer than
/// `failover.fence_timeout`. The leader hands our containers to another node
/// after `node_timeout`, and we must have let go before that, or the same volume
/// gets two writers.
async fn run_fence(
    cluster: Arc<ClusterNode>,
    failover: FailoverConfig,
    mut fence: Fence,
    stamp_path: PathBuf,
    fenced: Arc<AtomicU8>,
    observed: Arc<AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
) {
    let mut quorum = cluster.quorum();
    let mut lost_since: Option<Instant> = None;
    let mut ticker = tokio::time::interval(failover.probe_interval);
    let mut last_stamp: Option<Instant> = None;

    loop {
        // Also wakes when quorum changes, not only every `probe_interval`:
        // the first tick lands before raft has caught up, and waiting a whole
        // interval after that to notice quorum is back holds every container
        // for no reason on a restart. The fence timeout is measured with
        // `Instant`s, so observing more often does not shorten it.
        tokio::select! {
            _ = ticker.tick() => {}
            changed = quorum.changed() => {
                if !changed {
                    ticker.tick().await;
                }
            }
        }
        let has_quorum = quorum.has_quorum();
        // What a restart reads to decide whether to hold (see `quorum_stamp`),
        // so a failed write only costs the next restart its closed start.
        if has_quorum && last_stamp.is_none_or(|at| at.elapsed() >= failover.probe_interval) {
            last_stamp = Some(Instant::now());
            if let Err(e) = crate::quorum_stamp::write(&stamp_path, crate::quorum_stamp::unix_now())
            {
                warn!(error = %e, path = %stamp_path.display(), "cannot record the last quorum time");
            }
        }
        // The countdown starts at the first miss, so say when that was: the
        // fence warning only appears once the whole timeout has passed.
        match (has_quorum, lost_since) {
            (false, None) => {
                lost_since = Some(Instant::now());
                warn!(timeout = ?failover.fence_timeout, "quorum lost, fencing if it stays gone");
            }
            (true, Some(at)) => {
                lost_since = None;
                info!(after = ?at.elapsed(), "quorum regained");
            }
            _ => {}
        }
        match fence.observe(has_quorum, Instant::now(), failover.fence_timeout) {
            FenceAction::Fence => {
                warn!(
                    timeout = ?failover.fence_timeout,
                    "no quorum, stopping local containers"
                );
                fenced.store(fence.state().as_u8(), Ordering::Relaxed);
            }
            FenceAction::Release => {
                // Also the normal path on a healthy start: the fence opens on
                // the first tick that sees a quorum.
                info!("quorum confirmed, containers may start");
                fenced.store(fence.state().as_u8(), Ordering::Relaxed);
                wake.notify_one();
            }
            FenceAction::None => {}
        }
        // Every call is an observation, whatever it decided; this lets the
        // scheduler tell "genuinely fenced" from "not asked yet".
        observed.store(fence.is_observed(), Ordering::Relaxed);
    }
}

/// How often the leader checks whether a git export is due. Short, so a change is
/// pushed promptly; the git2/age work runs via `spawn_blocking` (see
/// `run_git_export`), so polling fast never blocks the executor.
const GIT_BACKUP_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Leader-only: mirrors `cluster_config`/stacks/configs/secrets into the admin's
/// git repo whenever `cfg.backup` is set and something tracked changed, pushing
/// as soon as a change is seen. Generates the cluster's ssh deploy keypair on the
/// first tick it finds it missing.
///
/// Every export is a full rebuild of the tracked tree from raft state
/// (`cl_backup::tree::build`). That used to race the webhook-triggered pull
/// (`routes::git_backup::run_pull`): a commit pushed straight to the repo sat
/// unseen by raft until its webhook landed, and an unrelated change in between
/// made the next export force-push stale raft state over it, silently reverting
/// it. `api_state`, when the api is up, lets this loop pull through the same path
/// right before exporting, so a pending remote-only commit is folded into raft
/// first.
async fn watch_git_backup(
    cluster: Arc<ClusterNode>,
    config_rx: tokio::sync::watch::Receiver<Arc<ClusterConfig>>,
    key_rx: tokio::sync::watch::Receiver<Option<Arc<ClusterKey>>>,
    data_dir: PathBuf,
    api_state: Option<cl_api::AppState>,
) {
    let dir = data_dir.join("git-backup");
    // The pull path computes its baseline fresh from live raft state each call,
    // so there is no persisted local state to desync across leadership changes.
    // The export path uses this single bare repo for pushing.
    let cache_path = data_dir.join("git_backup_cache.json");
    let mut ticker = tokio::time::interval(GIT_BACKUP_POLL_INTERVAL);
    let cache_state = cl_backup::cache_state::CacheState::load(&cache_path);
    let mut last_snapshot: Option<cl_backup::snapshot::Snapshot> = cache_state.last_snapshot;
    let mut secret_cache = cache_state.secret_cache;
    // `ClusterState::version` of the last pass that found nothing to export; the snapshot is
    // only rebuilt once the state moved past it.
    let mut unchanged_since: Option<u64> = None;

    loop {
        match &api_state {
            Some(api) => tokio::select! {
                _ = ticker.tick() => {}
                _ = api.nudges.git_export.notified() => {}
            },
            None => {
                ticker.tick().await;
            }
        }

        if !cluster.is_leader() {
            continue;
        }
        let Some(backup_cfg) = config_rx.borrow().backup.clone() else {
            continue;
        };

        let Some(key) = key_rx.borrow().clone() else {
            // No cluster key on this node yet - secrets can't be decrypted
            // to re-encrypt for the export. Keep polling; a key delivered
            // later (or a fresh leader with one) picks this back up.
            continue;
        };

        // Held for the whole pass: a rollback commit must be applied by its own pull before an
        // export rebuilds the tree from raft on top of it.
        let _export_guard = cl_api::routes::git_backup::export_guard().lock().await;
        let state = cluster.snapshot().await;
        // Nothing was applied since a pass that found the export already up to date.
        if unchanged_since == Some(state.version) {
            continue;
        }
        // A configuration reset to a git commit has already put the remote back; exporting the
        // cluster's current state now would undo it. The export resumes once the nodes are back.
        if cl_update::reset::in_flight(&state) {
            continue;
        }
        let snapshot = cl_backup::snapshot::Snapshot::from_state(&state);
        if last_snapshot.as_ref() == Some(&snapshot) {
            unchanged_since = Some(state.version);
            continue;
        }

        // Pull first: an export rebuilds the whole tree from raft state, and a
        // commit on the remote that raft has not seen (manual push, webhook in
        // flight) would be clobbered. See this function's doc comment.
        let state = match &api_state {
            Some(app_state) => {
                if let Err(e) = cl_api::routes::git_backup::run_pull(app_state).await {
                    warn!(error = %e, "git backup: pre-export pull failed");
                }
                cluster.snapshot().await
            }
            None => state,
        };
        let snapshot = cl_backup::snapshot::Snapshot::from_state(&state);
        if last_snapshot.as_ref() == Some(&snapshot) {
            unchanged_since = Some(state.version);
            continue;
        }
        let empty_snapshot = cl_backup::snapshot::Snapshot::default();
        let changes =
            cl_backup::snapshot::diff(last_snapshot.as_ref().unwrap_or(&empty_snapshot), &snapshot);
        let message = cl_backup::snapshot::commit_message(&changes);

        if !cl_backup::deploy_key::is_present(&state) {
            if let Err(e) = generate_and_publish_deploy_key(&cluster, &key).await {
                warn!(error = %e, "git backup: could not generate deploy key");
                continue;
            }
        }
        // Re-read: either just published the deploy key above, or another
        // leader term already had, but this node's watched `state` predates
        // it either way.
        let state = cluster.snapshot().await;

        let author = api_state
            .as_ref()
            .and_then(|a| a.git_export_author.lock().take());
        let (result, updated_cache) = run_git_export_blocking(
            state.clone(),
            key,
            backup_cfg.clone(),
            dir.clone(),
            message.clone(),
            secret_cache,
            author,
        )
        .await;
        secret_cache = updated_cache;
        let last_export = match &result {
            Ok(commit) => {
                last_snapshot = Some(snapshot);
                cl_backup::status::LastExport {
                    at: unix_now(),
                    summary: message,
                    // A no-op export (nothing differed from the remote tip)
                    // produced no new commit, but that must not erase the
                    // last-known-good one: `last_known_good_commit` is the
                    // baseline a later pull diffs against, and without it
                    // that pull falsely sees the whole `secrets/` subtree as
                    // changed and force-pushes over the remote.
                    commit: cl_backup::status::commit_to_record(commit.clone(), &state),
                    error: None,
                }
            }
            Err(e) => {
                warn!(error = %e, "git backup export failed");
                cl_backup::status::LastExport {
                    at: unix_now(),
                    summary: message,
                    commit: None,
                    error: Some(e.to_string()),
                }
            }
        };

        // Persist regardless of outcome: `run_git_export` may have already
        // re-encrypted (and cached) secrets even on a failed attempt (e.g. a
        // push rejected after the local commit), and that cache entry is
        // still valid to reuse next tick.
        let cache_state = cl_backup::cache_state::CacheState {
            last_snapshot: last_snapshot.clone(),
            secret_cache: secret_cache.clone(),
        };
        if let Err(e) = cache_state.save(&cache_path) {
            warn!(error = %e, "git backup: could not persist change-detection cache");
        }

        if let Err(e) = publish_last_export(&cluster, &last_export).await {
            warn!(error = %e, "git backup: could not publish export status");
        }
    }
}

/// The blocking git2/age work for one export attempt - includes the actual
/// network push, so it must never run straight off the watcher loop's async
/// stack (see `clouduler-drive-sync-blocks-runtime`: the same mistake there
/// starved raft heartbeats). `run_git_export_blocking` is the only caller and
/// runs this via `spawn_blocking`.
fn run_git_export(
    state: &cl_raft::state::ClusterState,
    key: &ClusterKey,
    backup_cfg: &cl_config::GitBackupConfig,
    dir: &Path,
    message: &str,
    secret_cache: &mut cl_backup::tree::SecretCache,
    author: Option<&(String, String)>,
) -> anyhow::Result<Option<String>> {
    let recipient = cl_backup::age::parse_recipient(&backup_cfg.age_recipient)?;
    let private_key_pem = cl_backup::deploy_key::load_private(state, key)
        .context("this node's cluster key cannot open the git deploy key")?;
    // Pulls and reconciles open the same on-disk repo from other tasks.
    let _repo_guard = cl_backup::git::lock_repo();

    let mut repo =
        cl_backup::git::GitBackup::open_or_init(dir, &backup_cfg.repo_url, &backup_cfg.branch)?;
    // Signed with the deploy key, which a pull that requires signed commits trusts on its own.
    if backup_cfg.require_signed_commits {
        repo = repo.with_ssh_signing(&private_key_pem)?;
    }
    // A fresh leader has no local cache; reuse what the remote already holds.
    if let Err(e) = repo.seed_secret_cache(secret_cache, &private_key_pem) {
        tracing::warn!(error = %e, "git backup: could not read committed secrets from the remote");
    }
    let files = cl_backup::tree::build(state, key, &recipient, secret_cache);
    let author_ref = author.map(|(n, e)| (n.as_str(), e.as_str()));
    let oid = repo.sync(&files, message, &private_key_pem, author_ref)?;
    Ok(oid.map(|oid| oid.to_string()))
}

/// Runs `run_git_export` on a blocking thread and hands the (possibly
/// updated) `secret_cache` back alongside the result, since `tree::build`
/// mutates it as it re-encrypts secrets and that has to survive the trip
/// across `spawn_blocking`'s owned closure.
async fn run_git_export_blocking(
    state: Arc<cl_raft::state::ClusterState>,
    key: Arc<ClusterKey>,
    backup_cfg: cl_config::GitBackupConfig,
    dir: PathBuf,
    message: String,
    secret_cache: cl_backup::tree::SecretCache,
    author: Option<(String, String)>,
) -> (anyhow::Result<Option<String>>, cl_backup::tree::SecretCache) {
    let cache_before_attempt = secret_cache.clone();
    match tokio::task::spawn_blocking(move || {
        let mut secret_cache = secret_cache;
        let result = run_git_export(
            &state,
            &key,
            &backup_cfg,
            &dir,
            &message,
            &mut secret_cache,
            author.as_ref(),
        );
        (result, secret_cache)
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => (
            Err(anyhow!("git export task panicked: {e}")),
            cache_before_attempt,
        ),
    }
}

async fn generate_and_publish_deploy_key(
    cluster: &Arc<ClusterNode>,
    key: &ClusterKey,
) -> anyhow::Result<()> {
    let keypair = cl_backup::deploy_key::DeployKeypair::generate()?;
    let public_entry = cl_backup::deploy_key::public_config_entry(&keypair);
    let private_entry = cl_backup::deploy_key::private_secret_entry(&keypair, key)?;

    let response = cluster
        .submit(Request::PutConfig {
            name: public_entry.name,
            content: public_entry.content,
            owner: None,
        })
        .await?;
    if let Some(error) = response.error {
        bail!("publishing the deploy public key: {error}");
    }

    let response = cluster
        .submit(Request::PutSecret {
            name: private_entry.name,
            sealed: private_entry.sealed,
            key_fingerprint: private_entry.key_fingerprint,
            owner: None,
        })
        .await?;
    if let Some(error) = response.error {
        bail!("publishing the deploy private key: {error}");
    }

    info!("git backup: generated a new ssh deploy key, add its public half as a write-capable deploy key on the repo");
    Ok(())
}

async fn publish_last_export(
    cluster: &Arc<ClusterNode>,
    export: &cl_backup::status::LastExport,
) -> anyhow::Result<()> {
    let content = cl_raft::state::base64_encode(&serde_json::to_vec(export)?);
    let response = cluster
        .submit(Request::PutConfig {
            name: cl_backup::status::LAST_EXPORT_CONFIG.to_string(),
            content,
            owner: None,
        })
        .await?;
    if let Some(error) = response.error {
        bail!("publishing export status: {error}");
    }
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Write the replicated cluster config to this node's config file whenever it
/// changes, and broadcast the parsed config through `config_tx`. This is how a
/// web ui edit reaches every node, including one that was down during it. Most
/// config changes apply live via `config_tx` (see `docs/live-config.md`); the
/// file write makes a restarted daemon boot from the last agreed config. Still
/// restart-only: raft's listen address, data dir and cluster identity.
async fn watch_cluster_config(
    cluster: Arc<ClusterNode>,
    config_path: PathBuf,
    interval: std::time::Duration,
    config_tx: tokio::sync::watch::Sender<Arc<ClusterConfig>>,
    reload: Arc<tokio::sync::Notify>,
) {
    // Whatever is on disk right now is taken as already applied, so a restart
    // does not rewrite an identical file and log a change that did not happen.
    let mut written = 0;
    let mut ticker = tokio::time::interval(interval);

    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            // Forget what was applied, so the replicated config is
            // broadcast again and the local file restored from it if
            // someone edited it by hand.
            _ = reload.notified() => written = 0,
        }
        let Some(entry) = cluster.read(|s| s.cluster_config.clone()).await else {
            continue;
        };
        if entry.generation == written {
            continue;
        }

        match ClusterConfig::parse(&entry.yaml) {
            Ok(parsed) => {
                // The address this node is to be reached at may have moved.
                // The rpc server starts answering there at once, next to the
                // address raft membership still holds, so the leader can
                // verify it and move membership over.
                if let Some(addr) = parsed
                    .node(&cluster.name)
                    .and_then(|node| parsed.rpc_addr(node))
                {
                    cluster.set_rpc_addr(addr);
                }
                let _ = config_tx.send(Arc::new(parsed));
            }
            Err(e) => {
                warn!(error = %e, "replicated cluster config failed to parse, not broadcasting it")
            }
        }

        let current = match tokio::fs::read_to_string(&config_path).await {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                warn!(error = %e, path = %config_path.display(), "cannot read the local cluster config");
                String::new()
            }
        };
        if current == entry.yaml {
            written = entry.generation;
            continue;
        }

        match write_atomically(&config_path, entry.yaml.as_bytes()).await {
            Ok(()) => {
                written = entry.generation;
                info!(
                    generation = entry.generation,
                    path = %config_path.display(),
                    "cluster config updated"
                );
            }
            Err(e) => {
                warn!(error = %e, path = %config_path.display(), "cannot write the config file")
            }
        }
    }
}

/// Re-read the cluster key file and hand it to every subsystem if it changed
/// on disk (restored from backup, rotated by hand). A missing or unreadable
/// file keeps the key already loaded: a reload must never leave the node
/// worse off than it was.
fn reload_cluster_key(path: &Path, key_tx: &tokio::sync::watch::Sender<Option<Arc<ClusterKey>>>) {
    match ClusterKey::load(path) {
        Ok(key) => {
            let fingerprint = key.fingerprint();
            let changed = key_tx.send_if_modified(|current| {
                if current.as_ref().map(|k| k.fingerprint()) == Some(fingerprint.clone()) {
                    return false;
                }
                *current = Some(Arc::new(key));
                true
            });
            if changed {
                info!(%fingerprint, "cluster key reloaded");
            }
        }
        Err(e) => {
            warn!(error = %e, path = %path.display(), "cannot reload the cluster key, keeping the current one")
        }
    }
}

/// Write through a temp file in the same directory, so a reader never sees a
/// half written config.
async fn write_atomically(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let temp = path.with_extension("tmp");
    tokio::fs::write(&temp, contents).await?;
    tokio::fs::rename(&temp, path).await
}

/// The cluster config as replicated state currently has it, falling back to
/// `boot` only for the brief window before any leader has published one, or
/// if the replicated copy fails to parse.
pub fn live_config(
    state: &cl_raft::state::ClusterState,
    boot: &ClusterConfig,
) -> Arc<ClusterConfig> {
    match &state.cluster_config {
        Some(entry) => ClusterConfig::parse_shared(&entry.yaml).unwrap_or_else(|e| {
            warn!(error = %e, "replicated cluster config failed to parse, using the config this node booted with");
            Arc::new(boot.clone())
        }),
        None => Arc::new(boot.clone()),
    }
}

/// Keep the replicated roster in step with the config for as long as this node
/// leads: seeded on every leadership change and on a timer in between.
///
/// The timer is not just a safety net: a node newly added to the config is not
/// yet a raft voter/learner, so it never appears in `quorum`'s `reachable` set
/// and adding it never flips `quorum.changed()`. Without the timer `seed_roster`
/// (the only caller of `add_manager`/`add_worker`) would never rerun for it.
/// `probe_interval` is reused from `failover`, as in `reap_removed_nodes`.
///
/// `cfg` is only the boot config; a node joining later changes the replicated
/// `ClusterConfig`, which a join pushes straight into raft. So the roster is
/// seeded from that, falling back to `cfg` only before `seed_config` has
/// published anything.
async fn watch_leadership(
    cfg: ClusterConfig,
    config_path: PathBuf,
    cluster: Arc<ClusterNode>,
    probe_interval: Duration,
) {
    let mut quorum = cluster.quorum();
    let mut ticker = tokio::time::interval(probe_interval);
    loop {
        let status = quorum.status();
        info!(
            quorum = status.has_quorum,
            leader = ?status.leader,
            reachable = status.reachable.len(),
            voters = status.voters,
            "cluster status"
        );

        if status.is_leader(cluster.id) {
            if let Err(e) = seed_config(&config_path, &cluster).await {
                warn!(error = %e, "could not publish the cluster config");
            }

            // Up to 0.32 the cluster network had its own `type: internal`.
            cl_config::legacy_cleanup!(through = "0.33", {
                if let Err(e) = store_upgraded_config(&cluster).await {
                    warn!(error = %e, "could not store the upgraded cluster config");
                }
            });

            // Up to 0.34 there were `type: wireguard` networks.
            cl_config::legacy_cleanup!(through = "0.35", {
                if let Err(e) = store_upgraded_config(&cluster).await {
                    warn!(error = %e, "could not store the upgraded cluster config");
                }
            });

            let current = live_config(&*cluster.snapshot().await, &cfg);
            if let Err(e) = seed_roster(&current, &cluster).await {
                warn!(error = %e, "could not publish the node roster");
            }

            // `status.reachable` (including this node) growing past one voter is
            // the signal that a manager `clouduler emergency` left for dead is
            // back: end emergency mode here instead of waiting for an operator.
            // See `ClusterState::emergency_stack`.
            if status.reachable.len() > 1 && cluster.read(|s| s.in_emergency()).await {
                match cluster.submit(Request::ClearEmergency).await {
                    Ok(response) if response.error.is_none() => {
                        info!("another manager is reachable again, ending emergency mode");
                    }
                    Ok(response) => {
                        warn!(error = ?response.error, "could not clear emergency mode")
                    }
                    Err(e) => warn!(error = %e, "could not clear emergency mode"),
                }
            }
        }

        tokio::select! {
            _ = ticker.tick() => {}
            changed = quorum.changed() => {
                if !changed {
                    return;
                }
            }
        }
    }
}

/// Ask any other configured peer whether this node was deleted through the API
/// while down, and if so wipe local secrets rather than rejoin (or keep cluster
/// key material for a decommissioned machine).
///
/// A restarting node cannot tell from its own state: raft stops delivering log
/// entries once it leaves membership, so its `removed` copy is frozen. A live
/// peer's copy is authoritative. An unreachable peer is not evidence of removal:
/// this only acts on a peer's confirmation and gives up quietly if none answer
/// (first node still forming, or a brief partition).
async fn bail_if_removed(
    cfg: &ClusterConfig,
    this_node: &Node,
    node_name: &str,
    data_dir: &Path,
) -> Result<()> {
    let own_id = this_node.id;

    // Peers only answer a caller that proves it holds the cluster key, so a
    // node with no readable key cannot ask. That is not evidence of removal
    // either way, and such a node could not have been serving raft traffic
    // before it went down, so skipping the check loses nothing.
    let key = match ClusterKey::load(&cfg.secrets.key_file) {
        Ok(key) => Arc::new(key),
        Err(e) => {
            debug!(error = %e, "no usable cluster key, cannot ask peers whether this node was removed");
            return Ok(());
        }
    };

    for (name, node) in &cfg.nodes {
        if name == node_name {
            continue;
        }
        let Some(addr) = cfg.rpc_addr(node) else {
            continue;
        };

        let client = cl_raft::Client::connect(addr.to_string(), cl_raft::fixed_key(key.clone()));
        let state = match tokio::time::timeout(Duration::from_secs(5), client.state()).await {
            Ok(Ok(state)) => state,
            _ => continue,
        };

        if state.removed.contains(&own_id) {
            warn!(
                node = %node_name,
                confirmed_by = %name,
                "this node was removed from the cluster while it was down; wiping local secrets"
            );
            wipe_local_secrets(cfg, data_dir);
            return Err(Removed.into());
        }
        return Ok(());
    }
    Ok(())
}

/// Best effort: a file already gone is not a failure, and a removed node
/// should not fail to start over one leftover file it could not delete.
fn wipe_local_secrets(cfg: &ClusterConfig, data_dir: &Path) {
    for path in [&cfg.secrets.key_file, &cfg.secrets.node_key_file] {
        if let Err(e) = std::fs::remove_file(path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                warn!(path = %path.display(), error = %e, "could not remove secret file");
            }
        }
    }
    if let Err(e) = std::fs::remove_dir_all(data_dir.join("raft")) {
        if e.kind() != std::io::ErrorKind::NotFound {
            warn!(path = %data_dir.join("raft").display(), error = %e, "could not remove local raft state");
        }
    }
}

/// The first manager by name is the one that forms it. That rule is
/// deterministic, so several managers starting at once cannot each form their
/// own cluster.
async fn form_cluster(cfg: &ClusterConfig, node_name: &str, cluster: &ClusterNode) -> Result<()> {
    let founder = cfg
        .managers()
        .next()
        .map(|(name, _)| name.clone())
        .context("config has no manager")?;

    if node_name != founder || cluster.is_initialized().await? {
        return Ok(());
    }

    let members: BTreeMap<_, _> = cfg
        .managers()
        .filter_map(|(_name, node)| {
            Some((
                node_id(node.id),
                BasicNode::new(cfg.rpc_addr(node)?.to_string()),
            ))
        })
        .collect();
    info!(members = members.len(), "forming cluster");
    cluster.initialize(members).await?;
    Ok(())
}

/// Seed the replicated cluster config from the leader's file, once, on a
/// cluster that has never had one.
///
/// Only the very first leader does anything here. After that the stored config
/// is the authority and is only replaced through an explicit edit, so a node
/// starting with an out of date file cannot push it back over everyone else's.
async fn seed_config(config_path: &Path, cluster: &ClusterNode) -> Result<()> {
    if cluster.read(|s| s.cluster_config.is_some()).await {
        return Ok(());
    }

    let yaml = std::fs::read_to_string(config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    let response = cluster
        .submit(Request::PutClusterConfig {
            yaml,
            expect_generation: 0,
        })
        .await?;
    match response.error {
        // Another manager got there first, which is the expected race and not
        // a problem: both published the same file.
        Some(error) => info!(%error, "cluster config was already published"),
        None => info!("published the cluster config"),
    }
    Ok(())
}

/// Rewrite a replicated config still in an earlier release's form, which the next minor no
/// longer reads. Waits until every node runs this release: an older one cannot read the new
/// form.
async fn store_upgraded_config(cluster: &ClusterNode) -> Result<()> {
    let state = cluster.snapshot().await;
    let Some(entry) = &state.cluster_config else {
        return Ok(());
    };
    if !cl_config::needs_upgrade(&entry.yaml) {
        return Ok(());
    }
    let cfg = ClusterConfig::parse(&entry.yaml)?;
    let version = cl_config::version();
    let all_current = cfg
        .nodes
        .keys()
        .all(|name| state.nodes.get(name).is_some_and(|n| n.version == version));
    if !all_current {
        return Ok(());
    }
    let response = cluster
        .submit(Request::PutClusterConfig {
            yaml: serde_yaml::to_string(&cfg)?,
            expect_generation: entry.generation,
        })
        .await?;
    match response.error {
        Some(error) => anyhow::bail!("{error}"),
        None => {
            info!("stored the cluster config in its upgraded form");
            Ok(())
        }
    }
}

/// Publish every configured node into the replicated roster, and attach the
/// workers as learners so they receive state without voting.
async fn seed_roster(cfg: &ClusterConfig, cluster: &ClusterNode) -> Result<()> {
    let known = cluster.snapshot().await;

    // This node last: when the leader is itself being re-addressed, every
    // other member is moved first, while it can still lead them all at the
    // addresses they were verified on.
    let mut ordered: Vec<(&String, &Node)> = cfg.nodes.iter().collect();
    ordered.sort_by_key(|(_, node)| node_id(node.id) == cluster.id);

    for (name, node) in ordered {
        // Deleted through the API: the config file still lists it until an
        // operator edits it out, but the roster must not resurrect it just
        // because this leader's in-memory config is stale. Keyed by id, not
        // name, so a node re-provisioned under this name (fresh id) is never
        // caught by a previous instance's tombstone.
        if known.removed.contains(&node.id) {
            continue;
        }

        let Some(rpc_addr) = cfg.rpc_addr(node) else {
            warn!(node = %name, "skipping node with no internal address");
            continue;
        };

        // Same name, different id: this node was re-provisioned under an identity
        // `RemoveNode` never tombstoned (`clouduler init --force` after local
        // state was lost, or a co-manager `force_quorum` demoted rather than
        // dropped, then rejoined via `init --join`). The old id is still in raft
        // membership as a learner nothing will reach, at the address the new one
        // owns. Retiring it here, once, lets `reap_removed_nodes` clean it out.
        if let Some(previous) = known.nodes.get(name) {
            if previous.id != node.id {
                let response = cluster
                    .submit(Request::RetireNodeId { id: previous.id })
                    .await?;
                if let Some(error) = response.error {
                    warn!(node = %name, %error, "could not retire the previous node id");
                }
            }
        }

        // A node the roster has never seen joined after the cluster formed, so it
        // must be added to raft membership. A manager is checked again even once
        // known: a voter can be demoted without leaving the roster
        // (`force_quorum` disaster recovery does so on purpose), and re-checking
        // turns it back into a voter as soon as it is reachable.
        let id = node_id(node.id);
        let needs_membership = match node.role {
            NodeRole::Manager => !cluster.is_voter(id).await,
            NodeRole::Worker => !known.nodes.contains_key(name),
        };
        if needs_membership {
            let result = match node.role {
                NodeRole::Manager => cluster.add_manager(id, rpc_addr).await,
                NodeRole::Worker => cluster.add_worker(id, rpc_addr).await,
            };
            if let Err(e) = result {
                warn!(node = %name, error = %e, "could not add the node to raft membership");
                continue;
            }
        }

        // A member whose configured address differs from the one raft holds was
        // re-addressed. Peers dial the membership address, so it must follow the
        // config, for voters and learners alike, without changing who votes. The
        // move commits only once the node answers as itself at the new address;
        // until then membership and the roster entry keep the old one and this
        // pass retries every tick.
        if needs_readdress(cluster.member_addr(id).as_deref(), rpc_addr) {
            if let Err(e) = cluster.readdress(id, rpc_addr).await {
                warn!(node = %name, to = %rpc_addr, error = %e, "could not move the node to its new address yet");
                continue;
            }
        }

        let desired = to_state(name, node, cfg, rpc_addr, known.nodes.get(name));
        if known.nodes.get(name) != Some(&desired) {
            let response = cluster.submit(Request::UpsertNode(desired)).await?;
            if let Some(error) = response.error {
                warn!(node = %name, %error, "could not publish node");
            }
        }
    }

    Ok(())
}

/// Whether raft membership holds a different address than the config gives.
/// `None` means not a member (yet), which adding handles, not this.
fn needs_readdress(member_addr: Option<&str>, configured: std::net::SocketAddr) -> bool {
    member_addr.is_some_and(|held| held != configured.to_string())
}

/// Drop nodes removed through the API from actual raft membership. Separate from
/// `watch_leadership`, which only reruns on a quorum status change: a plain
/// `RemoveNode` write does not change it, so a removal could sit in the `removed`
/// tombstones without ever reaching raft. `remove_node` is a no-op once the node
/// is gone, so retrying every tick is harmless.
async fn reap_removed_nodes(cluster: Arc<ClusterNode>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        if !cluster.is_leader() {
            continue;
        }
        let known = cluster.snapshot().await;
        for id in &known.removed {
            if let Err(e) = cluster.remove_node(node_id(*id)).await {
                warn!(node = %id, error = %e, "could not drop removed node from raft membership");
            }
        }
    }
}

/// `cl_raft::PortProtocol` mirrors `cl_config::Protocol` structurally so
/// `cl-raft` does not depend on `cl-config`; this is the one place the two
/// meet, converting a node's declared open ports into replicated state.
fn to_port_protocol(protocol: cl_config::Protocol) -> cl_raft::PortProtocol {
    match protocol {
        cl_config::Protocol::Tcp => cl_raft::PortProtocol::Tcp,
        cl_config::Protocol::Udp => cl_raft::PortProtocol::Udp,
    }
}

/// Build the roster entry from config, keeping any availability the cluster has
/// already set. Draining a node from the ui must not be undone by a restart.
fn to_state(
    name: &str,
    node: &Node,
    cfg: &ClusterConfig,
    rpc_addr: std::net::SocketAddr,
    current: Option<&NodeState>,
) -> NodeState {
    NodeState {
        name: name.to_string(),
        id: node.id,
        role: match node.role {
            NodeRole::Manager => Role::Manager,
            NodeRole::Worker => Role::Worker,
        },
        rpc_addr,
        drives: node.drives.clone(),
        // Straight from the config, not merged with what is stored: the config
        // is the source of truth for what a node is, so removing a label there
        // has to actually remove it, or a stack keeps landing on a node that
        // no longer qualifies.
        labels: node.labels.clone(),
        last_resort: node.last_resort,
        availability: current
            .map(|c| c.availability)
            .unwrap_or(Availability::Active),
        egress_networks: node
            .network
            .iter()
            .filter(|(_, addr)| matches!(addr, cl_config::NodeAddress::Interface(_)))
            .map(|(name, _)| name.clone())
            .collect(),
        // An address-less listing of an unmanaged private network is routed into
        // for access only, so it is no placement candidate; on a managed
        // network the node address is optional and the node hosts regardless.
        networks: node
            .network
            .keys()
            .filter(|name| node.hosts_on(name, cfg.is_managed_network(name)))
            .cloned()
            .collect(),
        // Public networks declare open ports on the router address; egress
        // ones on the tunnel interface address (a VPN provider's port
        // forwarding, e.g. AirVPN). Either way, this is the set of ports the
        // scheduler may place a raw `x-clouduler.expose` entry on this node for.
        open_ports: node
            .network
            .iter()
            .filter_map(|(name, addr)| {
                let open_ports = addr.open_ports()?;
                if open_ports.is_empty() {
                    return None;
                }
                Some((
                    name.clone(),
                    open_ports
                        .iter()
                        .map(|p| (to_port_protocol(p.protocol), p.port))
                        .collect(),
                ))
            })
            .collect(),
        open_all_ports: node
            .network
            .iter()
            .filter(|(_, addr)| addr.opens_all_ports())
            .map(|(name, _)| name.clone())
            .collect(),
        // Not derived from this process's own environment: this runs on
        // whichever node currently leads, so `std::env::consts::ARCH` and the
        // local binary would describe the leader, not `name`. Left as
        // whatever is already stored (empty for a brand new node) and healed
        // by `report_self`, which is the one thing every node — including a
        // non-leader — runs about itself.
        arch: current.map(|c| c.arch.clone()).unwrap_or_default(),
        binary_hash: current.map(|c| c.binary_hash.clone()).unwrap_or_default(),
        ui_hash: current.and_then(|c| c.ui_hash.clone()),
        started_at: current.map(|c| c.started_at).unwrap_or_default(),
        node_pubkey: current.and_then(|c| c.node_pubkey.clone()),
        memory_total_bytes: current.map(|c| c.memory_total_bytes).unwrap_or_default(),
        version: current.map(|c| c.version.clone()).unwrap_or_default(),
        gpus: current.map(|c| c.gpus.clone()).unwrap_or_default(),
        images: current.map(|c| c.images.clone()).unwrap_or_default(),
    }
}

/// Keep this node's own `arch`, `binary_hash`, `version`, `memory_total_bytes`
/// and `gpus` accurate in the roster. These are facts only the node itself can
/// observe, so every node runs this about itself regardless of leadership;
/// `seed_roster` never touches them.
///
/// Also heals a roster entry that predates one of these fields: `to_state` only
/// fills a field in when creating the node, so it would otherwise stay empty/zero
/// forever.
/// When this process first reported itself, close enough to its start for `NodeState::started_at`.
static STARTED_AT: std::sync::OnceLock<i64> = std::sync::OnceLock::new();

async fn report_self(
    node_name: String,
    cluster: Arc<ClusterNode>,
    node_pubkey: Option<String>,
    gpus_rx: tokio::sync::watch::Receiver<Option<cl_raft::state::NodeGpus>>,
    docker: cl_docker::DockerHandle,
    data_dir: PathBuf,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    loop {
        interval.tick().await;
        let state = cluster.snapshot().await;
        let Some(current) = state.nodes.get(&node_name).cloned() else {
            continue;
        };
        // Owned copy so the shared snapshot is not held across the docker calls below.
        drop(state);
        let arch = std::env::consts::ARCH.to_string();
        let binary_hash = current_binary_hash();
        let memory_total_bytes = cl_api::routes::nodes::total_memory_bytes();
        let version = cl_config::version().to_string();
        let started_at = *STARTED_AT.get_or_init(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        // Only a manager serves a ui; the directory name is the hash of the zip it came from.
        let ui_hash = if current.role == Role::Manager {
            cl_update::ui::serving_dir(&data_dir, &version)
                .and_then(|dir| dir.file_name().map(|n| n.to_string_lossy().into_owned()))
        } else {
            None
        };
        // Until the first detection finishes, keep what is already stored
        // rather than report a restarting node as having no GPUs.
        let gpus = gpus_rx
            .borrow()
            .clone()
            .map(Box::new)
            .unwrap_or_else(|| current.gpus.clone());
        let client = docker.get().await;
        let images = match client {
            Some(d) => match d.list_local_images().await {
                Ok(list) => list
                    .into_iter()
                    .flat_map(|i| i.repo_tags.into_iter().chain(i.repo_digests))
                    .filter(|r| !r.starts_with("<none>"))
                    .collect(),
                Err(_) => current.images.clone(),
            },
            None => current.images.clone(),
        };
        if current.version == version
            && current.images == images
            && current.gpus == gpus
            && current.arch == arch
            && current.binary_hash == binary_hash
            && current.ui_hash == ui_hash
            && current.started_at == started_at
            && current.node_pubkey == node_pubkey
            && current.memory_total_bytes == memory_total_bytes
        {
            continue;
        }
        let desired = NodeState {
            arch,
            binary_hash,
            ui_hash,
            started_at,
            node_pubkey: node_pubkey.clone(),
            memory_total_bytes,
            version,
            gpus,
            images,
            ..current
        };
        if let Err(e) = cluster.submit(Request::UpsertNode(desired)).await {
            warn!(error = %e, "could not report this node's arch, binary hash, memory total and public key");
        }
    }
}

/// Blake3 hash of the running binary, hex encoded. The self-update orchestrator
/// uses it to confirm a restarted node came back on the new binary. Empty on any
/// failure to read the executable, treated as "unknown" rather than a startup
/// error.
fn current_binary_hash() -> String {
    let Ok(path) = std::env::current_exe() else {
        return String::new();
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return String::new();
    };
    blake3::hash(&bytes).to_hex().to_string()
}

/// Log the fence-margin warnings for the current config, and again each time
/// the config changes. Services with their own `stop_grace_period` are checked
/// too, since one longer than the default is the same trap.
async fn warn_fence_margin(
    cluster: Arc<ClusterNode>,
    mut config_rx: tokio::sync::watch::Receiver<Arc<ClusterConfig>>,
) {
    let mut last: Vec<String> = Vec::new();
    loop {
        let cfg = config_rx.borrow_and_update().clone();
        let state = cluster.snapshot().await;
        let mut warnings: Vec<String> = cfg.failover.fence_margin_warning().into_iter().collect();
        let longest = state
            .stacks
            .values()
            .filter_map(|s| cl_config::StackFile::parse(&s.spec).ok())
            .flat_map(|f| f.services.into_values())
            .filter_map(|svc| svc.stop_grace_period)
            .max();
        if let Some(longest) = longest.filter(|g| *g > cfg.failover.stop_grace) {
            warnings.extend(
                cfg.failover
                    .fence_margin_warning_for(longest, "longest service stop_grace_period"),
            );
        }
        if warnings != last {
            for w in &warnings {
                warn!("{w}");
            }
            last = warnings;
        }
        if config_rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn readdress_is_only_needed_for_a_member_at_another_address() {
        let want: std::net::SocketAddr = "100.64.0.2:7373".parse().unwrap();
        assert!(super::needs_readdress(Some("10.10.0.2:7373"), want));
        assert!(!super::needs_readdress(Some("100.64.0.2:7373"), want));
        // Not a member yet: adding it is a different path.
        assert!(!super::needs_readdress(None, want));
    }

    use super::*;
    use cl_raft::state::{ClusterConfigEntry, ClusterState};

    fn boot_cfg() -> ClusterConfig {
        ClusterConfig::parse(include_str!("../../../examples/cluster.yaml"))
            .expect("example parses")
    }

    #[test]
    fn live_config_falls_back_to_boot_when_nothing_is_replicated_yet() {
        let state = ClusterState::default();
        assert_eq!(*live_config(&state, &boot_cfg()), boot_cfg());
    }

    #[test]
    fn live_config_prefers_the_replicated_copy() {
        let mut edited = boot_cfg();
        edited.cluster.name = "edited".to_string();
        let state = ClusterState {
            cluster_config: Some(ClusterConfigEntry {
                yaml: serde_yaml::to_string(&edited).expect("encodes"),
                generation: 1,
            }),
            ..ClusterState::default()
        };

        let live = live_config(&state, &boot_cfg());
        assert_eq!(live.cluster.name, "edited");
    }

    #[test]
    fn live_config_falls_back_to_boot_on_unparseable_replicated_yaml() {
        let state = ClusterState {
            cluster_config: Some(ClusterConfigEntry {
                yaml: "not: valid: cluster: config".to_string(),
                generation: 1,
            }),
            ..ClusterState::default()
        };

        assert_eq!(*live_config(&state, &boot_cfg()), boot_cfg());
    }
}
