//! The per-node reconcile loop: make docker match what the cluster decided.
//!
//! The diff is a pure function so every branch is testable without a docker
//! daemon. Applying it is the only part that touches the engine.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use cl_docker::{ContainerSpec, ContainerState, Docker, DockerError, LABEL_INSTANCE};
use cl_raft::ids::InstanceId;
use cl_raft::state::{Assignment, ClusterState, DesiredState, UpdatePhase};
use cl_raft::FenceState;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::error::Result;
use crate::progress::UpdateReporter;
use crate::registries::Registries;

/// Instances whose image this node's reconciler is pulling, shared with the api so
/// `GET /api/instances` can report "pulling". A count per instance, not a set: the api's
/// update path and this reconciler can pull concurrently and the first to finish must not
/// clear the mark. Use `pull_started` / `pull_finished`.
pub type PullTracker = Arc<RwLock<BTreeMap<InstanceId, usize>>>;

/// The last failed step of each instance this node's reconciler is retrying, shared with the
/// api so the ui can say why something does not start (an image with no build for this
/// architecture, a missing registry login, ...) instead of leaving it to the node's log. An
/// entry goes away on the step's next success or once the instance needs no action.
pub type StepErrors = Arc<RwLock<BTreeMap<InstanceId, String>>>;

/// Marks one more pull in flight for `id`.
pub async fn pull_started(tracker: &PullTracker, id: &InstanceId) {
    *tracker.write().await.entry(id.clone()).or_default() += 1;
}

/// Marks one pull for `id` done; the instance stops reading as pulling only
/// when the last one is.
pub async fn pull_finished(tracker: &PullTracker, id: &InstanceId) {
    let mut pulls = tracker.write().await;
    if let Some(count) = pulls.get_mut(id) {
        *count -= 1;
        if *count == 0 {
            pulls.remove(id);
        }
    }
}

/// What has to happen to one container to bring it in line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Not there at all, create and start it.
    Create(InstanceId),
    /// There but stopped, and it should be running.
    Start(InstanceId),
    /// Running but it should not be.
    Stop(InstanceId),
    /// Not ours any more, take it away.
    Remove(InstanceId),
    /// The spec changed, so it has to be replaced rather than restarted.
    Recreate(InstanceId),
    /// Not ours any more and already running on its new node: SIGKILL and remove, no grace.
    Kill(InstanceId),
}

impl Action {
    fn verb(&self) -> &'static str {
        match self {
            Action::Create(_) => "create",
            Action::Start(_) => "start",
            Action::Stop(_) => "stop",
            Action::Remove(_) => "remove",
            Action::Recreate(_) => "recreate",
            Action::Kill(_) => "kill",
        }
    }

    pub fn instance(&self) -> &InstanceId {
        match self {
            Action::Create(id)
            | Action::Start(id)
            | Action::Stop(id)
            | Action::Remove(id)
            | Action::Recreate(id)
            | Action::Kill(id) => id,
        }
    }
}

/// Turns the removal of an instance the cluster has since started on another node into a kill.
/// That copy is a second, stale writer: waiting out a clean shutdown helps nobody.
pub fn kill_started_elsewhere(actions: &mut [Action], state: &ClusterState, node: &str) {
    for action in actions.iter_mut() {
        let Action::Remove(id) = action else { continue };
        let assigned_elsewhere = state.assignments.get(id).is_some_and(|a| a.node != node);
        let running_elsewhere = state
            .container_status
            .get(id)
            .is_some_and(|s| s.running && s.node != node);
        if assigned_elsewhere && running_elsewhere {
            *action = Action::Kill(id.clone());
        }
    }
}

/// Instances this node still holds a container for that the cluster failed over while it was
/// unreachable, and whose new node has not got them running. The data here is the newest there
/// is, so the instance goes back to this node instead of finishing the move.
pub fn reclaimable(state: &ClusterState, actual: &[ContainerState], node: &str) -> Vec<InstanceId> {
    let usable =
        state.nodes.get(node).is_some_and(|n| n.schedulable()) && !state.unreachable.contains(node);
    if !usable {
        return Vec::new();
    }
    let mut found: Vec<InstanceId> = actual
        .iter()
        .filter_map(|c| c.labels.get(LABEL_INSTANCE)?.parse::<InstanceId>().ok())
        .filter(|id| {
            let Some(assignment) = state.assignments.get(id) else {
                return false;
            };
            assignment.node != node
                && assignment.desired == DesiredState::Running
                && assignment.migration.is_none()
                && state.failed_over_from.get(id).map(String::as_str) == Some(node)
                && !state
                    .container_status
                    .get(id)
                    .is_some_and(|s| s.running && s.node != node)
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// While emergency mode is on, drop every action touching a container outside the emergency
/// stack; other stacks' running containers are left exactly as they are.
pub fn restrict_to_emergency_stacks(
    actions: &mut Vec<Action>,
    emergency_stacks: &BTreeSet<String>,
) {
    if !emergency_stacks.is_empty() {
        actions.retain(|a| emergency_stacks.contains(&a.instance().stack));
    }
}

/// Claims the right to start an instance's container, held while the claim lives. `None`
/// while a move off this node has the instance down.
pub type StartGuard =
    Arc<dyn Fn(&InstanceId) -> Option<Box<dyn std::any::Any + Send + Sync>> + Send + Sync>;

/// `x-clouduler.priority` per stack name (lower is more important). A stack
/// missing from the map counts as 0.
pub type Priorities = BTreeMap<String, i32>;

fn priority_of(priorities: &Priorities, action: &Action) -> i32 {
    priorities
        .get(&action.instance().stack)
        .copied()
        .unwrap_or(0)
}

/// Puts the most important stacks first, keeping the order within a priority.
pub fn sort_by_priority(actions: &mut [Action], priorities: &Priorities) {
    actions.sort_by_key(|a| priority_of(priorities, a));
}

/// A fence's stops grouped by priority, least important group first, so the
/// most important stacks are the last to go down.
fn fence_stages(actions: &[Action], priorities: &Priorities) -> Vec<Vec<Action>> {
    let mut stages: BTreeMap<std::cmp::Reverse<i32>, Vec<Action>> = BTreeMap::new();
    for action in actions.iter().filter(|a| matches!(a, Action::Stop(_))) {
        stages
            .entry(std::cmp::Reverse(priority_of(priorities, action)))
            .or_default()
            .push(action.clone());
    }
    stages.into_values().collect()
}

/// What this node should be running, keyed by instance.
#[derive(Debug, Clone)]
pub struct Target {
    pub assignment: Assignment,
    pub spec: ContainerSpec,
    /// Fingerprint of the spec. A change means the container is replaced.
    pub revision: u64,
    /// How long to wait for a clean shutdown, from `stop_grace_period`.
    pub stop_grace: Duration,
}

/// Run a fence's stops concurrently, skipping any not yet begun once `still_fenced` says
/// the fence is gone. `stop` is real in `Reconciler::apply`, a stand-in in tests.
async fn stop_while_fenced<'a, F, Fut>(
    actions: &'a [Action],
    still_fenced: &(dyn Fn() -> bool + Sync),
    stop: F,
) where
    F: Fn(&'a Action) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    futures::future::join_all(actions.iter().filter(|a| matches!(a, Action::Stop(_))).map(
        |action| {
            let stop = &stop;
            async move {
                if !still_fenced() {
                    debug!(instance = %action.instance(), "fence released, not stopping");
                    return;
                }
                stop(action).await;
            }
        },
    ))
    .await;
}

/// Allowed on top of a container's stop grace before a fence's stop is
/// abandoned, for docker itself to answer.
const FENCE_STOP_SLACK: Duration = Duration::from_secs(10);

/// The built-in stop grace; the configured one is `failover.stop_grace`.
pub const DEFAULT_STOP_GRACE: Duration = cl_config::DEFAULT_STOP_GRACE;

/// Label carrying the spec revision, so drift is detectable without inspecting every field.
pub const LABEL_REVISION: &str = "clouduler.revision";

/// Label with the revision of every cluster secret the container was created with, as
/// `name=revision` pairs joined by commas. Not part of `LABEL_REVISION`: overwriting a
/// secret must not restart anything unless the operator asks. Names and numbers only.
pub const LABEL_SECRETS: &str = "clouduler.secrets";

/// Same as `LABEL_SECRETS` for the read-only configs. A config bind mount is replaced by rename, so a
/// running container keeps the old content until it restarts. `write: true` configs are not listed (they
/// are live-edited). Containers created before the label existed carry none and are never called stale.
pub const LABEL_CONFIGS: &str = "clouduler.configs";

/// The stack's own revision (`StackEntry::revision`) the container was created for, unhashed, so a reader
/// outside the scheduler can tell a container predates the latest deploy. Containers created before the
/// label existed carry none and are never called stale.
pub const LABEL_STACK_REVISION: &str = "clouduler.stack-revision";

/// `name=revision` pairs for `LABEL_SECRETS` / `LABEL_CONFIGS`, sorted by name.
pub fn encode_secret_revisions(revisions: &BTreeMap<String, u64>) -> String {
    revisions
        .iter()
        .map(|(name, revision)| format!("{name}={revision}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Inverse of `encode_secret_revisions`. Malformed pairs are skipped.
pub fn decode_secret_revisions(label: &str) -> BTreeMap<String, u64> {
    label
        .split(',')
        .filter_map(|pair| {
            let (name, revision) = pair.split_once('=')?;
            Some((name.to_string(), revision.parse().ok()?))
        })
        .collect()
}

/// Work out what to do. `Closed` stops everything and starts nothing (the cluster is about
/// to reassign the work); `Hold` changes nothing (this node cannot tell if its view is current).
pub fn diff(targets: &[Target], actual: &[ContainerState], gate: FenceState) -> Vec<Action> {
    let running: BTreeMap<InstanceId, &ContainerState> = actual
        .iter()
        .filter_map(|c| {
            let id = c.labels.get(LABEL_INSTANCE)?.parse::<InstanceId>().ok()?;
            Some((id, c))
        })
        .collect();

    if gate == FenceState::Hold {
        return Vec::new();
    }

    if gate == FenceState::Closed {
        return running
            .iter()
            .filter(|(_, c)| c.running)
            .map(|(id, _)| Action::Stop(id.clone()))
            .collect();
    }

    let mut actions = Vec::new();
    let mut wanted = BTreeSet::new();

    for target in targets {
        let id = &target.assignment.instance;
        wanted.insert(id.clone());

        let Some(current) = running.get(id) else {
            // Nothing here yet. A stopped assignment needs no container at all.
            if target.assignment.desired == DesiredState::Running {
                actions.push(Action::Create(id.clone()));
            }
            continue;
        };

        // A changed spec cannot be patched onto a live container, so replace it, but only one
        // that should be running: a stopped or migrating-away instance keeps its stale container
        // until wanted again, since recreating ends in `start`.
        let current_revision = current
            .labels
            .get(LABEL_REVISION)
            .and_then(|r| r.parse::<u64>().ok());
        if current_revision != Some(target.revision)
            && target.assignment.desired == DesiredState::Running
        {
            actions.push(Action::Recreate(id.clone()));
            continue;
        }

        match (target.assignment.desired, current.running) {
            (DesiredState::Running, false) => actions.push(Action::Start(id.clone())),
            (DesiredState::Stopped, true) => actions.push(Action::Stop(id.clone())),
            _ => {}
        }
    }

    // Anything managed by clouduler that this node is no longer assigned.
    for id in running.keys() {
        if !wanted.contains(id) {
            actions.push(Action::Remove(id.clone()));
        }
    }

    actions
}

/// Carry out a diff against the local docker daemon.
pub struct Reconciler {
    docker: Docker,
    pulling: PullTracker,
    step_errors: StepErrors,
    /// Where redeploy and update steps get recorded. `None` records nothing.
    progress: Option<UpdateReporter>,
    /// This node's updates in flight (see `cl_raft::InstanceUpdate`), by
    /// phase, so that a `Create`/`Start` finishing one reports how it went.
    /// Any other `Create` is a plain deploy and stays out of the record.
    updates: BTreeMap<InstanceId, UpdatePhase>,
    /// Registry logins for this pass, rebuilt per pass so changes apply on the next sweep and
    /// no password outlives the pass.
    registries: Registries,
    /// Stop grace for a container with no target to read one from.
    stop_grace: Duration,
    /// Claimed around every start: a move may have taken the instance since the plan.
    start_guard: StartGuard,
}

impl Reconciler {
    pub fn new(docker: Docker, pulling: PullTracker) -> Self {
        Self {
            docker,
            pulling,
            step_errors: StepErrors::default(),
            progress: None,
            updates: BTreeMap::new(),
            registries: Registries::default(),
            stop_grace: DEFAULT_STOP_GRACE,
            start_guard: Arc::new(|_| Some(Box::new(()) as Box<dyn std::any::Any + Send + Sync>)),
        }
    }

    /// Never start an instance that `start_guard` refuses.
    pub fn with_start_guard(mut self, start_guard: StartGuard) -> Self {
        self.start_guard = start_guard;
        self
    }

    /// Record failed steps in `step_errors` for the api to report.
    pub fn with_step_errors(mut self, step_errors: StepErrors) -> Self {
        self.step_errors = step_errors;
        self
    }

    async fn note_step(&self, action: &Action, result: &Result<()>) {
        let id = action.instance();
        let mut errors = self.step_errors.write().await;
        match result {
            Ok(()) => {
                errors.remove(id);
            }
            Err(e) => {
                errors.insert(id.clone(), format!("could not {}: {e}", action.verb()));
            }
        }
    }

    /// The cluster's `failover.stop_grace`, for stopping a container that has
    /// no target (one being removed).
    pub fn with_stop_grace(mut self, stop_grace: Duration) -> Self {
        self.stop_grace = stop_grace;
        self
    }

    /// Record every redeploy's steps, and the end of `updates`, through
    /// `progress`.
    pub fn with_progress(
        mut self,
        progress: UpdateReporter,
        updates: BTreeMap<InstanceId, UpdatePhase>,
    ) -> Self {
        self.progress = Some(progress);
        self.updates = updates;
        self
    }

    async fn report(&self, id: &InstanceId, phase: UpdatePhase, error: Option<String>) {
        if let Some(progress) = &self.progress {
            progress.report(id, phase, error).await;
        }
    }

    /// Pull private images with these logins (otherwise docker answers 401, same as for a missing repo).
    pub fn with_registries(mut self, registries: Registries) -> Self {
        self.registries = registries;
        self
    }

    /// Apply the actions; one failure does not abort the rest. With `fencing` (a fence's batch
    /// of stops plus a still-fenced check) stops run concurrently, each with its own grace, and
    /// a release drops the stops not yet begun.
    pub async fn apply(
        &self,
        actions: &[Action],
        targets: &[Target],
        actual: &[ContainerState],
        fencing: Option<&(dyn Fn() -> bool + Sync)>,
        priorities: &Priorities,
    ) -> Result<()> {
        let specs: BTreeMap<&InstanceId, &Target> = targets
            .iter()
            .map(|t| (&t.assignment.instance, t))
            .collect();

        if let Some(still_fenced) = fencing {
            // One stage per priority, so a more important stack outlives the ones it depends on.
            for stage in fence_stages(actions, priorities) {
                stop_while_fenced(&stage, still_fenced, |action| async {
                    let id = action.instance();
                    let target = specs.get(id).copied();
                    // One hung docker call must not hold the whole pass, and with
                    // it the start of everything else once the fence lifts.
                    let deadline = stop_timeout(target, self.stop_grace) + FENCE_STOP_SLACK;
                    match tokio::time::timeout(deadline, self.apply_one(action, target)).await {
                        Ok(Ok(())) => self.note_step(action, &Ok(())).await,
                        Ok(Err(e)) => {
                            warn!(instance = %id, error = %e, "reconcile step failed");
                            self.note_step(action, &Err(e)).await;
                        }
                        Err(_) => warn!(instance = %id, ?deadline, "stop timed out, moving on"),
                    }
                })
                .await;
            }
            self.reconcile_egress_attachments(targets, actual).await;
            self.reconcile_container_attachments(targets, actual).await;
            return Ok(());
        }

        for action in actions {
            let id = action.instance();
            // A create or start finishing an update someone else began.
            // A recreate records its own steps instead, see `replace`.
            let tracked = finishes_update(action, self.updates.get(id).copied());
            let result = self.apply_one(action, specs.get(id).copied()).await;
            if let Err(e) = &result {
                warn!(instance = %id, error = %e, "reconcile step failed");
            }
            self.note_step(action, &result).await;
            // Nothing to report for a start skipped because a move has the instance.
            if tracked && (self.start_guard)(id).is_some() {
                // A container with a healthcheck is only started, not yet
                // known good: the sweep promotes it to `Started` once docker
                // reports it healthy (`health_gate`), or fails the update.
                let has_healthcheck = specs.get(id).is_some_and(|t| t.spec.healthcheck.is_some());
                match result {
                    Ok(()) if has_healthcheck => self.report(id, UpdatePhase::Starting, None).await,
                    Ok(()) => self.report(id, UpdatePhase::Started, None).await,
                    Err(e) => {
                        self.report(id, UpdatePhase::Failed, Some(e.to_string()))
                            .await
                    }
                }
            }
        }

        // An instance with nothing left to do has converged.
        self.step_errors
            .write()
            .await
            .retain(|id, _| actions.iter().any(|a| a.instance() == id));
        self.reconcile_egress_attachments(targets, actual).await;
        self.reconcile_container_attachments(targets, actual).await;
        Ok(())
    }

    /// Attach a running container that should be on an egress network but is not (typically it
    /// started before the network existed; `Create`/`Recreate` are the only other attach
    /// points and do not fire again). Runs every tick: `connect_network` and
    /// `set_default_route` are idempotent, which is simpler than tracking what was fixed.
    async fn reconcile_egress_attachments(&self, targets: &[Target], actual: &[ContainerState]) {
        let running: BTreeMap<InstanceId, &ContainerState> = actual
            .iter()
            .filter_map(|c| {
                let id = c.labels.get(LABEL_INSTANCE)?.parse::<InstanceId>().ok()?;
                Some((id, c))
            })
            .collect();

        for target in targets {
            if target.assignment.desired != DesiredState::Running {
                continue;
            }
            let Some(egress) = &target.spec.egress_network else {
                continue;
            };
            let Some(state) = running.get(&target.assignment.instance) else {
                continue;
            };
            if !state.running {
                continue;
            }
            if state.networks.contains(egress) {
                // Already attached, but the node set or this service's
                // networks may have changed since the routes were pinned, and
                // a container started before this existed never had them.
                // The default route is redone too: the docker network can be
                // recreated under a running container (to add its ipv6 side),
                // which reconnects it with a fresh interface and no routes.
                // Idempotent (`ip route replace`).
                let name = target.assignment.instance.container_name();
                if let Err(e) = self.route_egress(&name, &target.spec).await {
                    warn!(instance = %target.assignment.instance, error = %e, "cannot keep this container's routes on its egress network");
                }
                continue;
            }

            let id = &target.assignment.instance;
            info!(instance = %id, network = %egress, "attaching a running container to its egress network");
            if let Err(e) = self.docker.connect_network(&state.id, egress, None).await {
                warn!(instance = %id, network = %egress, error = %e, "cannot attach the egress network");
                continue;
            }
            let name = id.container_name();
            if let Err(e) = self.route_egress(&name, &target.spec).await {
                warn!(instance = %id, network = %egress, error = %e, "cannot route this container's traffic out the egress network");
            }
        }
    }

    /// Pull the image unless it is already here (creating against an unseen image fails).
    async fn ensure_image(&self, id: &InstanceId, image: &str) -> Result<()> {
        // Presence, not a repo digest: a local image without one is still
        // usable, and pulling it would fail whenever its registry is down.
        if self.docker.image_exists(image).await? {
            return Ok(());
        }
        info!(%image, "pulling");
        pull_started(&self.pulling, id).await;
        let result = self
            .docker
            .pull_as(image, self.registries.for_image(image))
            .await;
        pull_finished(&self.pulling, id).await;
        result?;
        Ok(())
    }

    /// Whether `image` is here or can be pulled now. Pulls it when missing, so a following
    /// create or start finds it.
    pub async fn can_obtain_image(&self, id: &InstanceId, image: &str) -> bool {
        match self.ensure_image(id, image).await {
            Ok(()) => true,
            Err(e) => {
                warn!(instance = %id, %image, error = %e, "cannot obtain image");
                false
            }
        }
    }

    /// `docker.create`, healing an image whose layers vanished from the node's storage.
    ///
    /// Docker keeps the image's metadata, so `image_exists` says yes and no pull happens, but
    /// every create fails with a 500 naming a missing layer directory (a wiped or restored
    /// graph-driver dir). Drop the image, pull it again and create once more.
    async fn create_container(&self, id: &InstanceId, spec: &ContainerSpec) -> Result<String> {
        match self.docker.create(spec).await {
            Err(e) if is_missing_layer_error(&e) => {
                warn!(instance = %id, image = %spec.image, error = %e, "image layers are missing on disk, removing the image and pulling it again");
                if let Err(rm) = self.docker.remove_image_forced(&spec.image).await {
                    if !rm.is_not_found() {
                        warn!(instance = %id, image = %spec.image, error = %rm, "cannot remove the damaged image");
                    }
                }
                self.ensure_image(id, &spec.image).await?;
                Ok(self.docker.create(spec).await?)
            }
            other => Ok(other?),
        }
    }

    /// Seeds, then sets ownership, so the stack's values win over the image's.
    async fn prepare_volumes(&self, id: &InstanceId, spec: &ContainerSpec) -> Result<()> {
        self.seed_volumes(id, spec).await?;
        cl_docker::apply_volume_ownership(&spec.ownership)?;
        Ok(())
    }

    /// Fill the spec's seeded volumes from its image, before the container that mounts them exists.
    async fn seed_volumes(&self, id: &InstanceId, spec: &ContainerSpec) -> Result<()> {
        if spec.seeds.is_empty() {
            return Ok(());
        }
        if let Err(e) = self.docker.seed_volumes(&spec.image, &spec.seeds).await {
            warn!(instance = %id, error = %e, "cannot seed the volumes from the image");
            return Err(e.into());
        }
        Ok(())
    }

    /// False once the cluster has moved `id` off this node. Without a way to look, true.
    async fn still_assigned(&self, id: &InstanceId) -> bool {
        match &self.progress {
            Some(reporter) => reporter.still_assigned(id).await,
            None => true,
        }
    }

    async fn apply_one(&self, action: &Action, target: Option<&Target>) -> Result<()> {
        let name = action.instance().container_name();

        match action {
            Action::Create(id) => {
                let Some(target) = target else {
                    warn!(instance = %id, "no spec to create from");
                    return Ok(());
                };
                self.ensure_image(id, &target.spec.image).await?;
                // The pull can take long enough for the cluster to give the instance back to
                // the node it failed over from.
                if !self.still_assigned(id).await {
                    info!(instance = %id, "no longer assigned here, not creating");
                    return Ok(());
                }
                let Some(_guard) = (self.start_guard)(id) else {
                    info!(instance = %id, "down for a move, not creating");
                    return Ok(());
                };
                self.prepare_volumes(id, &target.spec).await?;
                info!(instance = %id, "creating");
                let container_id = self.create_container(id, &target.spec).await?;
                if let Some(egress) = &target.spec.egress_network {
                    self.docker
                        .connect_network(&container_id, egress, None)
                        .await?;
                }
                self.connect_container_networks(&container_id, &target.spec)
                    .await?;
                self.docker.start(&name).await?;
                self.route_egress(&name, &target.spec).await?;
                self.route_container_networks(&name, &target.spec).await?;
            }
            Action::Start(id) => {
                let Some(guard) = (self.start_guard)(id) else {
                    info!(instance = %id, "down for a move, not starting");
                    return Ok(());
                };
                info!(instance = %id, "starting");
                if let Some(target) = target {
                    cl_docker::apply_volume_ownership(&target.spec.ownership)?;
                }
                if let Err(e) = self.docker.start(&name).await {
                    if let (true, Some(target)) = (is_stale_network_error(&e), target) {
                        warn!(instance = %id, error = %e, "container's network no longer exists, recreating");
                        // `replace` claims its own, after its pull.
                        drop(guard);
                        return self.replace(id, target, &name).await;
                    }
                    return Err(e.into());
                }
                // A fresh start means a fresh pid, so a route pinned to the
                // old one is gone too: has to be redone every time, not just
                // on create.
                if let Some(target) = target {
                    self.route_egress(&name, &target.spec).await?;
                    self.route_container_networks(&name, &target.spec).await?;
                }
            }
            Action::Stop(id) => {
                info!(instance = %id, "stopping");
                self.docker
                    .stop(&name, stop_timeout(target, self.stop_grace))
                    .await?;
            }
            Action::Kill(id) => {
                info!(instance = %id, "killing: it already runs on another node");
                // Force removal is a SIGKILL, with no grace period.
                self.docker.remove(&name, true).await?;
            }
            Action::Remove(id) => {
                info!(instance = %id, "removing");
                self.docker
                    .stop(&name, stop_timeout(target, self.stop_grace))
                    .await
                    .ok();
                self.docker.remove(&name, true).await?;
            }
            Action::Recreate(id) => {
                let Some(target) = target else {
                    warn!(instance = %id, "no spec to recreate from");
                    return Ok(());
                };
                info!(instance = %id, "recreating after a spec change");
                self.replace(id, target, &name).await?;
            }
        }
        Ok(())
    }

    /// Stops (if running), force-removes, then creates and starts a fresh container from
    /// `target`'s current spec. Shared by `Action::Recreate` and `Action::Start`'s stale-network
    /// recovery; every step lands in the replicated update record.
    async fn replace(&self, id: &InstanceId, target: &Target, name: &str) -> Result<()> {
        let result = self.replace_steps(id, target, name).await;
        match &result {
            Ok(true) => self.report(id, UpdatePhase::Started, None).await,
            // Left alone for a move.
            Ok(false) => {}
            Err(e) => {
                self.report(id, UpdatePhase::Failed, Some(e.to_string()))
                    .await
            }
        }
        result.map(drop)
    }

    async fn replace_steps(&self, id: &InstanceId, target: &Target, name: &str) -> Result<bool> {
        self.report(id, UpdatePhase::Pulling, None).await;
        self.ensure_image(id, &target.spec.image).await?;
        // Claimed after the pull, so a slow one does not hold up a move's turn.
        let Some(_guard) = (self.start_guard)(id) else {
            return Ok(false);
        };

        self.report(id, UpdatePhase::Stopping, None).await;
        self.docker
            .stop(name, stop_timeout(Some(target), self.stop_grace))
            .await
            .ok();
        self.docker.remove(name, true).await.ok();

        self.report(id, UpdatePhase::Starting, None).await;
        self.prepare_volumes(id, &target.spec).await?;
        let container_id = self.create_container(id, &target.spec).await?;
        if let Some(egress) = &target.spec.egress_network {
            self.docker
                .connect_network(&container_id, egress, None)
                .await?;
        }
        self.connect_container_networks(&container_id, &target.spec)
            .await?;
        self.docker.start(name).await?;
        self.route_egress(name, &target.spec).await?;
        self.route_container_networks(name, &target.spec).await?;
        Ok(true)
    }

    /// Attach a created container to every container-kind network it uses, at its pinned
    /// address (and, for a router, the interface name its image expects).
    async fn connect_container_networks(
        &self,
        container: &str,
        spec: &ContainerSpec,
    ) -> Result<()> {
        for att in &spec.container_networks {
            // Already attached at create time.
            if spec.network.as_deref() == Some(att.docker_network.as_str()) {
                continue;
            }
            self.docker
                .connect_network_named(
                    container,
                    &att.docker_network,
                    Some(att.ip),
                    att.ifname.as_deref(),
                )
                .await?;
        }
        Ok(())
    }

    /// Put the routes of every container-kind attachment into the container's namespace
    /// (`ip route replace`, so repeatable; this swaps a client's `prohibit` for the real route
    /// once the router exists), and keep proxy addresses on the overlay when a `0.0.0.0/0`
    /// network took the default route.
    async fn route_container_networks(&self, name: &str, spec: &ContainerSpec) -> Result<()> {
        if spec.container_networks.is_empty() {
            return Ok(());
        }
        for att in &spec.container_networks {
            self.docker.apply_netns_routes(name, &att.routes).await?;
        }
        if spec.container_on_primary() && !spec.container_networks.iter().any(|a| a.default_route) {
            // Docker gave the segment's own gateway as the default route; a
            // client of a narrower range must have none but the router's.
            // Fails when there is none, which is fine.
            let _ = self
                .docker
                .apply_netns_routes(name, &[vec!["del".into(), "default".into()]])
                .await;
        }
        if spec.egress_network.is_none() {
            self.pin_proxy_routes(name, spec).await?;
        }
        Ok(())
    }

    /// Per-tick catch-up for container-kind networks, like `reconcile_egress_attachments`:
    /// late routers, moved routers and changed node sets refresh routes, and an unattached
    /// container gets connected. Idempotent.
    async fn reconcile_container_attachments(&self, targets: &[Target], actual: &[ContainerState]) {
        let running: BTreeMap<InstanceId, &ContainerState> = actual
            .iter()
            .filter_map(|c| {
                let id = c.labels.get(LABEL_INSTANCE)?.parse::<InstanceId>().ok()?;
                Some((id, c))
            })
            .collect();

        for target in targets {
            if target.assignment.desired != DesiredState::Running
                || target.spec.container_networks.is_empty()
            {
                continue;
            }
            let id = &target.assignment.instance;
            let Some(state) = running.get(id) else {
                continue;
            };
            if !state.running {
                continue;
            }
            let mut attached = true;
            for att in &target.spec.container_networks {
                if state.networks.contains(&att.docker_network) {
                    continue;
                }
                info!(instance = %id, network = %att.docker_network, "attaching a running container to its container network");
                if let Err(e) = self
                    .docker
                    .connect_network_named(
                        &state.id,
                        &att.docker_network,
                        Some(att.ip),
                        att.ifname.as_deref(),
                    )
                    .await
                {
                    warn!(instance = %id, network = %att.docker_network, error = %e, "cannot attach the container network");
                    attached = false;
                }
            }
            if !attached {
                continue;
            }
            let name = id.container_name();
            if let Err(e) = self.route_container_networks(&name, &target.spec).await {
                warn!(instance = %id, error = %e, "cannot apply the container network routes");
            }
        }
    }

    /// Points a started container's default route at its egress network, if
    /// it has one, and keeps the proxy's node addresses on the overlay.
    async fn route_egress(&self, name: &str, spec: &ContainerSpec) -> Result<()> {
        let Some(egress) = &spec.egress_network else {
            return Ok(());
        };
        self.docker.set_default_route(name, egress).await?;
        self.pin_proxy_routes(name, spec).await
    }

    /// Without this, a published route resolves to a node address off the overlay, follows the
    /// egress default route and dies in the bridge's kill-switch.
    async fn pin_proxy_routes(&self, name: &str, spec: &ContainerSpec) -> Result<()> {
        let Some(gateway) = spec.pinned_gateway else {
            return Ok(());
        };
        if spec.pinned_routes.is_empty() {
            return Ok(());
        }
        self.docker
            .pin_routes(name, gateway, &spec.pinned_routes)
            .await?;
        Ok(())
    }
}

/// The least time a container with a healthcheck gets to turn healthy, counted
/// from the update reaching `Starting`, before the update is failed. A
/// healthcheck that allows longer (`start_period + interval * retries`) extends it.
pub const HEALTH_TIMEOUT_SECS: i64 = 5 * 60;

/// What a freshly started container's health says about the update that
/// started it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthGate {
    /// No healthcheck, or it passed: the update succeeded.
    Ready,
    /// The healthcheck has not passed yet.
    Wait,
    /// It never will: it is still not healthy once the deadline has passed.
    Failed(&'static str),
}

const UNHEALTHY_REASON: &str = "the new container is unhealthy";
const UNHEALTHY_TIMEOUT_REASON: &str = "the new container did not become healthy in time";
/// What `roll_batch` appends to a failed update's error once it has put the previous image back.
pub const ROLLED_BACK_NOTE: &str = "; rolled back to ";

/// Whether a failed update only failed its health gate, was not rolled back, and its container
/// has since turned healthy: a slow starter that came good after the deadline, so the update did
/// succeed after all. After a rollback the healthy container is the old image, which is no success.
pub fn failure_recovered(error: Option<&str>, health: Option<cl_docker::HealthState>) -> bool {
    let Some(error) = error else { return false };
    (error.starts_with(UNHEALTHY_REASON) || error.starts_with(UNHEALTHY_TIMEOUT_REASON))
        && !error.contains(ROLLED_BACK_NOTE)
        && health == Some(cl_docker::HealthState::Healthy)
}

/// Decides an update's fate from its new container's health and how long it
/// has been `Starting`. `window_secs` is how long its healthcheck tolerates
/// failing. A slow starter (Nextcloud upgrading itself) turns unhealthy while
/// it works and recovers, so unhealthy is only final once the deadline passes.
pub fn health_gate(
    health: Option<cl_docker::HealthState>,
    waited_secs: i64,
    window_secs: Option<i64>,
) -> HealthGate {
    use cl_docker::HealthState as H;
    let deadline = HEALTH_TIMEOUT_SECS.max(window_secs.unwrap_or(0));
    match health {
        Option::None | Some(H::None) | Some(H::Healthy) => HealthGate::Ready,
        Some(H::Unhealthy) if waited_secs >= deadline => HealthGate::Failed(UNHEALTHY_REASON),
        Some(H::Starting) if waited_secs >= deadline => {
            HealthGate::Failed(UNHEALTHY_TIMEOUT_REASON)
        }
        Some(H::Unhealthy | H::Starting) => HealthGate::Wait,
    }
}

/// Whether applying `action` brings up the new container of an update at `phase`. A missing
/// container counts mid-update (not when queued); a stopped one only once the old container
/// is gone, else we would restart the one being replaced.
fn finishes_update(action: &Action, phase: Option<UpdatePhase>) -> bool {
    use UpdatePhase::*;
    matches!(
        (action, phase),
        (
            Action::Create(_),
            Some(Pulling | Stopping | Starting | Failed)
        ) | (Action::Start(_), Some(Starting | Failed))
    )
}

/// Whether a docker error means the container's network was torn down and rebuilt under it
/// (same bridge name, new network id, e.g. after a daemon restart). Docker refuses to start
/// it and `diff()` keeps choosing `Start` forever instead of `Recreate`. Dockerd gives only
/// a generic 500, so this matches the message (like `DockerError::is_not_found`).
fn is_stale_network_error(e: &DockerError) -> bool {
    e.to_string().contains("Could not attach to network")
}

/// Whether a create failed because a layer of the image is gone from the graph driver's
/// directory, e.g. `stat /var/lib/docker/btrfs/subvolumes/<id>: no such file or directory`.
/// Dockerd gives only a generic 500, so this matches the message.
fn is_missing_layer_error(e: &DockerError) -> bool {
    let msg = e.to_string();
    msg.contains("no such file or directory")
        && [
            "/subvolumes/",
            "/overlay2/",
            "/diff/",
            "/layerdb/",
            "/aufs/",
            "/zfs/",
        ]
        .iter()
        .any(|dir| msg.contains(dir))
}

fn stop_timeout(target: Option<&Target>, fallback: Duration) -> Duration {
    target.map(|t| t.stop_grace).unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    #[test]
    fn important_stacks_start_first_and_stop_last() {
        let id = |stack: &str| InstanceId::new(stack, "web", 0);
        let priorities: Priorities = [("db".into(), -1), ("app".into(), 5)].into();
        let mut actions = vec![
            Action::Create(id("app")),
            Action::Create(id("misc")),
            Action::Create(id("db")),
        ];
        sort_by_priority(&mut actions, &priorities);
        let order: Vec<_> = actions
            .iter()
            .map(|a| a.instance().stack.as_str())
            .collect();
        assert_eq!(order, ["db", "misc", "app"]);

        let stops = vec![
            Action::Stop(id("db")),
            Action::Stop(id("app")),
            Action::Stop(id("misc")),
            Action::Start(id("misc")),
        ];
        let stages: Vec<Vec<_>> = fence_stages(&stops, &priorities)
            .iter()
            .map(|s| s.iter().map(|a| a.instance().stack.clone()).collect())
            .collect();
        assert_eq!(stages, [vec!["app"], vec!["misc"], vec!["db"]]);
    }

    #[test]
    fn emergency_mode_only_acts_on_the_emergency_stacks_containers() {
        let mut actions = vec![
            Action::Remove(InstanceId::new("other", "db", 0)),
            Action::Stop(InstanceId::new("other", "web", 0)),
            Action::Recreate(InstanceId::new("site", "web", 0)),
            Action::Create(InstanceId::new("site", "db", 0)),
        ];
        restrict_to_emergency_stacks(&mut actions, &BTreeSet::new());
        assert_eq!(actions.len(), 4, "no emergency: nothing is filtered");
        restrict_to_emergency_stacks(&mut actions, &["site".to_string()].into());
        assert_eq!(actions.len(), 2);
        assert!(actions.iter().all(|a| a.instance().stack == "site"));
    }

    #[tokio::test]
    async fn concurrent_pulls_of_one_instance_keep_it_marked_until_the_last_finishes() {
        let tracker = PullTracker::default();
        let id = InstanceId::new("s", "web", 0);
        pull_started(&tracker, &id).await;
        pull_started(&tracker, &id).await;
        pull_finished(&tracker, &id).await;
        assert!(tracker.read().await.contains_key(&id));
        pull_finished(&tracker, &id).await;
        assert!(tracker.read().await.is_empty());
        // A stray extra finish is harmless.
        pull_finished(&tracker, &id).await;
    }

    #[test]
    fn a_health_failure_without_rollback_recovers_when_healthy() {
        use cl_docker::HealthState as H;
        let err = Some("the new container is unhealthy; nothing to roll back");
        assert!(failure_recovered(err, Some(H::Healthy)));
        assert!(!failure_recovered(err, Some(H::Unhealthy)));
        assert!(!failure_recovered(err, None));
        let rolled = Some("the new container is unhealthy; rolled back to sha256:abc");
        assert!(!failure_recovered(rolled, Some(H::Healthy)));
        assert!(!failure_recovered(Some("cancelled: x"), Some(H::Healthy)));
    }

    #[test]
    fn health_gate_waits_then_fails_but_passes_without_a_check() {
        use cl_docker::HealthState as H;
        assert_eq!(health_gate(None, 0, None), HealthGate::Ready);
        assert_eq!(health_gate(Some(H::None), 0, None), HealthGate::Ready);
        assert_eq!(health_gate(Some(H::Healthy), 0, None), HealthGate::Ready);
        assert_eq!(health_gate(Some(H::Starting), 10, None), HealthGate::Wait);
        assert!(matches!(
            health_gate(Some(H::Starting), HEALTH_TIMEOUT_SECS, None),
            HealthGate::Failed(_)
        ));
        // Unhealthy may recover: only final at the deadline.
        assert_eq!(health_gate(Some(H::Unhealthy), 120, None), HealthGate::Wait);
        assert!(matches!(
            health_gate(Some(H::Unhealthy), HEALTH_TIMEOUT_SECS, None),
            HealthGate::Failed(_)
        ));
        // A long healthcheck window stretches the deadline past 5 minutes.
        let window = Some(15 * 60 + 90);
        assert_eq!(
            health_gate(Some(H::Unhealthy), HEALTH_TIMEOUT_SECS + 1, window),
            HealthGate::Wait
        );
        assert!(matches!(
            health_gate(Some(H::Starting), 15 * 60 + 90, window),
            HealthGate::Failed(_)
        ));
    }

    use super::*;
    use cl_docker::{RunState, LABEL_MANAGED, MANAGED_VALUE};
    use cl_raft::state::Assignment;
    use std::collections::HashMap;

    #[test]
    fn recognises_the_stale_network_error_dockerd_reports_on_start() {
        let e = DockerError::NotFound(
            "failed to set up container networking: Could not attach to network \
             032b9da4a7c728461a048d7b4da2011c2527a8ec9647b994876b041da23b408b: \
             rpc error: code = NotFound desc = network ... not found"
                .to_string(),
        );
        assert!(is_stale_network_error(&e));
    }

    #[test]
    fn recognises_a_missing_image_layer_on_create() {
        let e = DockerError::Other(
            "Docker responded with status code 500: stat \
             /mnt/ssd/docker-data/btrfs/subvolumes/4cba96d1: no such file or directory"
                .to_string(),
        );
        assert!(is_missing_layer_error(&e));
        let e = DockerError::Other("no such file or directory: /etc/foo".to_string());
        assert!(!is_missing_layer_error(&e));
    }

    #[test]
    fn an_unrelated_docker_error_is_not_mistaken_for_a_stale_network() {
        let e = DockerError::NotFound("no such image".to_string());
        assert!(!is_stale_network_error(&e));
    }

    fn target(service: &str, index: u32, desired: DesiredState, revision: u64) -> Target {
        let instance = InstanceId::new("site", service, index);
        Target {
            assignment: Assignment {
                instance: instance.clone(),
                node: "n1".into(),
                desired,
                image_digest: None,
                migration: None,
            },
            spec: ContainerSpec {
                name: instance.container_name(),
                image: "nginx".into(),
                stack: "site".into(),
                service: service.into(),
                instance: instance.to_string(),
                ..Default::default()
            },
            revision,
            stop_grace: DEFAULT_STOP_GRACE,
        }
    }

    fn container(service: &str, index: u32, running: bool, revision: u64) -> ContainerState {
        let instance = InstanceId::new("site", service, index);
        let mut labels = HashMap::new();
        labels.insert(LABEL_INSTANCE.to_string(), instance.to_string());
        labels.insert(LABEL_MANAGED.to_string(), MANAGED_VALUE.to_string());
        labels.insert(LABEL_REVISION.to_string(), revision.to_string());

        ContainerState {
            id: format!("id-{service}-{index}"),
            image: "nginx".into(),
            image_digest: None,
            running,
            status: if running {
                RunState::Running
            } else {
                RunState::Created
            },
            health: None,
            exit_code: None,
            labels,
            started_at: None,
            networks: BTreeSet::new(),
            ..Default::default()
        }
    }

    #[test]
    fn a_missing_container_is_created() {
        let targets = vec![target("web", 0, DesiredState::Running, 1)];
        let actions = diff(&targets, &[], FenceState::Open);
        assert_eq!(
            actions,
            vec![Action::Create(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn a_stopped_assignment_creates_nothing() {
        let targets = vec![target("web", 0, DesiredState::Stopped, 1)];
        assert!(diff(&targets, &[], FenceState::Open).is_empty());
    }

    #[test]
    fn a_stopped_container_that_should_run_is_started() {
        let targets = vec![target("web", 0, DesiredState::Running, 1)];
        let actual = vec![container("web", 0, false, 1)];
        assert_eq!(
            diff(&targets, &actual, FenceState::Open),
            vec![Action::Start(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn a_running_container_that_should_not_run_is_stopped() {
        let targets = vec![target("web", 0, DesiredState::Stopped, 1)];
        let actual = vec![container("web", 0, true, 1)];
        assert_eq!(
            diff(&targets, &actual, FenceState::Open),
            vec![Action::Stop(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn a_correct_container_needs_nothing() {
        let targets = vec![target("web", 0, DesiredState::Running, 1)];
        let actual = vec![container("web", 0, true, 1)];
        assert!(diff(&targets, &actual, FenceState::Open).is_empty());
    }

    #[test]
    fn a_changed_spec_forces_a_recreate() {
        let targets = vec![target("web", 0, DesiredState::Running, 2)];
        let actual = vec![container("web", 0, true, 1)];
        assert_eq!(
            diff(&targets, &actual, FenceState::Open),
            vec![Action::Recreate(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn a_stale_spec_does_not_restart_a_stopped_instance() {
        // An instance migrating away is recorded as stopped. Recreating ends
        // in `start`, which would put it back up on the node it is leaving.
        let targets = vec![target("web", 0, DesiredState::Stopped, 2)];
        let actual = vec![container("web", 0, true, 1)];
        assert_eq!(
            diff(&targets, &actual, FenceState::Open),
            vec![Action::Stop(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn a_container_without_a_revision_label_is_recreated() {
        let targets = vec![target("web", 0, DesiredState::Running, 1)];
        let mut actual = vec![container("web", 0, true, 1)];
        actual[0].labels.remove(LABEL_REVISION);
        assert_eq!(
            diff(&targets, &actual, FenceState::Open),
            vec![Action::Recreate(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn an_unassigned_container_is_removed() {
        let actual = vec![container("old", 0, true, 1)];
        assert_eq!(
            diff(&[], &actual, FenceState::Open),
            vec![Action::Remove(InstanceId::new("site", "old", 0))]
        );
    }

    #[test]
    fn fencing_stops_everything_and_starts_nothing() {
        let targets = vec![
            target("web", 0, DesiredState::Running, 1),
            target("db", 0, DesiredState::Running, 1),
        ];
        let actual = vec![container("web", 0, true, 1), container("db", 0, false, 1)];

        let actions = diff(&targets, &actual, FenceState::Closed);
        // Only the running one needs stopping, and nothing gets created.
        assert_eq!(
            actions,
            vec![Action::Stop(InstanceId::new("site", "web", 0))]
        );
    }

    /// A cluster where site/web/0 was failed over from n1 (this node) to n2.
    fn failed_over_state() -> ClusterState {
        use cl_raft::state::{NodeState, Request, Role};
        let mut state = ClusterState::default();
        for name in ["n1", "n2"] {
            state.apply(&Request::UpsertNode(NodeState::new(
                name,
                uuid::Uuid::new_v4(),
                Role::Manager,
                "10.0.0.1:7373".parse().unwrap(),
            )));
        }
        let web = InstanceId::new("site", "web", 0);
        let assign = |state: &mut ClusterState, node: &str| {
            let r = state.apply(&Request::Assign {
                instance: web.clone(),
                node: node.into(),
                drives: BTreeSet::new(),
            });
            assert!(r.error.is_none(), "{:?}", r.error);
        };
        assign(&mut state, "n1");
        state.apply(&Request::SetReachable {
            node: "n1".into(),
            reachable: false,
        });
        assign(&mut state, "n2");
        state.apply(&Request::SetReachable {
            node: "n1".into(),
            reachable: true,
        });
        state
    }

    fn report(state: &mut ClusterState, node: &str, running: bool) {
        use cl_raft::state::Request;
        state.apply(&Request::ReportContainerStatus {
            node: node.into(),
            running: [(InstanceId::new("site", "web", 0), running)].into(),
            secret_revisions: BTreeMap::new(),
            config_revisions: BTreeMap::new(),
        });
    }

    #[test]
    fn an_instance_already_running_elsewhere_is_killed_not_stopped() {
        let mut state = failed_over_state();
        report(&mut state, "n2", true);
        let web = InstanceId::new("site", "web", 0);
        let mut actions = vec![
            Action::Remove(web.clone()),
            Action::Remove(InstanceId::new("site", "gone", 0)),
        ];
        kill_started_elsewhere(&mut actions, &state, "n1");
        assert_eq!(actions[0], Action::Kill(web));
        // No other node runs it: the ordinary removal stays.
        assert!(matches!(actions[1], Action::Remove(_)));
    }

    #[test]
    fn an_instance_not_yet_running_elsewhere_is_removed_normally() {
        let mut state = failed_over_state();
        report(&mut state, "n2", false);
        let mut actions = vec![Action::Remove(InstanceId::new("site", "web", 0))];
        kill_started_elsewhere(&mut actions, &state, "n1");
        assert!(matches!(actions[0], Action::Remove(_)));
    }

    #[test]
    fn a_failed_over_instance_is_reclaimed_until_the_new_node_runs_it() {
        let mut state = failed_over_state();
        let held = [container("web", 0, false, 1)];
        let web = InstanceId::new("site", "web", 0);
        assert_eq!(reclaimable(&state, &held, "n1"), vec![web.clone()]);

        // Still pulling or syncing on n2: nothing running there yet.
        report(&mut state, "n2", false);
        assert_eq!(reclaimable(&state, &held, "n1"), vec![web]);

        // n2 got it running: n1's copy is stale and not to be taken back.
        report(&mut state, "n2", true);
        assert!(reclaimable(&state, &held, "n1").is_empty());
        assert!(state.failed_over_from.is_empty());
    }

    #[test]
    fn only_the_node_it_failed_over_from_reclaims_and_only_with_a_container() {
        let state = failed_over_state();
        let held = [container("web", 0, false, 1)];
        assert!(reclaimable(&state, &held, "n2").is_empty());
        assert!(reclaimable(&state, &[], "n1").is_empty());
    }

    #[test]
    fn a_node_still_marked_unreachable_does_not_reclaim() {
        let mut state = failed_over_state();
        state.unreachable.insert("n1".into());
        let held = [container("web", 0, false, 1)];
        assert!(reclaimable(&state, &held, "n1").is_empty());
    }

    #[test]
    fn containers_with_unparseable_labels_are_ignored() {
        let targets = vec![target("web", 0, DesiredState::Running, 1)];
        let mut actual = vec![container("web", 0, true, 1)];
        actual[0]
            .labels
            .insert(LABEL_INSTANCE.to_string(), "nonsense".to_string());

        // The bad container is invisible to us, so the real one gets created.
        assert_eq!(
            diff(&targets, &actual, FenceState::Open),
            vec![Action::Create(InstanceId::new("site", "web", 0))]
        );
    }

    #[test]
    fn a_hold_changes_nothing() {
        // A running container that is wanted, one that is not, a missing one
        // and a stale one: a fence on hold touches none of them.
        let targets = vec![
            target("web", 0, DesiredState::Running, 1),
            target("db", 0, DesiredState::Running, 1),
        ];
        let actual = vec![
            container("web", 0, true, 1),
            container("old", 0, true, 1),
            container("cache", 0, false, 1),
        ];
        assert!(diff(&targets, &actual, FenceState::Hold).is_empty());
    }

    #[tokio::test]
    async fn fence_stops_run_concurrently() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let actions: Vec<Action> = (0..4)
            .map(|i| Action::Stop(InstanceId::new("site", "web", i)))
            .collect();
        let done = AtomicUsize::new(0);
        let started = std::time::Instant::now();

        stop_while_fenced(&actions, &|| true, |_| async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            done.fetch_add(1, Ordering::Relaxed);
        })
        .await;

        assert_eq!(done.load(Ordering::Relaxed), 4);
        // Run one after another these would take 400ms.
        assert!(started.elapsed() < Duration::from_millis(300));
    }

    #[tokio::test]
    async fn fence_stops_not_yet_begun_are_dropped_once_released() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let actions: Vec<Action> = (0..3)
            .map(|i| Action::Stop(InstanceId::new("site", "web", i)))
            .collect();
        let checks = AtomicUsize::new(0);
        let stopped = AtomicUsize::new(0);

        // Released after the first stop has been allowed.
        stop_while_fenced(
            &actions,
            &|| checks.fetch_add(1, Ordering::Relaxed) < 1,
            |_| async {
                stopped.fetch_add(1, Ordering::Relaxed);
            },
        )
        .await;

        assert_eq!(stopped.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_released_fence_stops_nothing() {
        let actions = vec![Action::Stop(InstanceId::new("site", "web", 0))];
        stop_while_fenced(&actions, &|| false, |_| async {
            panic!("stopped under a released fence")
        })
        .await;
    }

    #[test]
    fn secret_revisions_round_trip_through_the_label() {
        let revisions = BTreeMap::from([("db".to_string(), 3), ("api.key".to_string(), 12)]);
        let label = encode_secret_revisions(&revisions);
        assert_eq!(label, "api.key=12,db=3");
        assert_eq!(decode_secret_revisions(&label), revisions);
        assert!(decode_secret_revisions("").is_empty());
        assert_eq!(
            decode_secret_revisions("db=3,junk,x=notanumber"),
            BTreeMap::from([("db".to_string(), 3)])
        );
    }
}
