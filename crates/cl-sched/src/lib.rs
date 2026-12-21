//! Placement and the per-node reconcile loop.

pub mod container_net;
pub mod deps;
pub mod error;
pub mod images;
pub(crate) mod jobs;
pub mod link_health;
pub mod materialize;
pub mod place;
pub mod plan;
pub mod progress;
pub mod rebalance;
pub mod reconcile;
pub mod registries;
pub mod run;
pub mod spec;

pub use error::{Result, SchedError};
pub use link_health::{LinkHealth, LinkSample, LinkState, LinkSummary};
pub use materialize::{docker_api_socket_path, Materialized, Materializer};
pub use place::{candidates, place, Constraint, Decision, PlaceOutcome, Unplaceable};
pub use plan::{expand, Desired, GpuNeeds, NvidiaNeed};
pub use progress::UpdateReporter;
pub use reconcile::{
    diff, pull_finished, pull_started, Action, PullTracker, Reconciler, StepErrors, Target,
    LABEL_CONFIGS, LABEL_REVISION, LABEL_SECRETS,
};
pub use registries::{Registries, StoredLogin};
pub use run::{desired_instances, Scheduler};
