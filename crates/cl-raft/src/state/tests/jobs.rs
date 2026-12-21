use super::*;

fn with_stack() -> ClusterState {
    let mut state = cluster();
    let r = state.apply(&Request::DeployStack {
        name: "s".into(),
        spec: "services: {}".into(),
        at: 0,
    });
    assert!(r.is_ok(), "{:?}", r.error);
    state
}

fn claim(state: &mut ClusterState, at: i64, manual: bool) -> Response {
    state.apply(&Request::ClaimJobRun {
        stack: "s".into(),
        service: "j".into(),
        node: "n1".into(),
        scheduled_at: at,
        manual,
        at: at + 1,
    })
}

fn finish(state: &mut ClusterState, id: u64, ok: bool) -> Response {
    state.apply(&Request::FinishJobRun {
        stack: "s".into(),
        service: "j".into(),
        id,
        ok,
        exit_code: Some(if ok { 0 } else { 3 }),
        message: "x".repeat(1000),
        at: 500,
    })
}

#[test]
fn a_tick_fires_once_even_if_two_leaders_claim_it() {
    let mut state = with_stack();
    assert!(claim(&mut state, 600, false).is_ok());
    let version = state.version;
    let again = claim(&mut state, 600, false);
    assert!(!again.is_ok());
    assert!(!claim(&mut state, 540, false).is_ok());
    assert_eq!(state.version, version);
    assert_eq!(state.jobs["s.j"].runs.len(), 1);
    assert_eq!(state.jobs["s.j"].last_scheduled, 600);
}

#[test]
fn a_claim_needs_a_known_stack_and_node() {
    let mut state = with_stack();
    let r = state.apply(&Request::ClaimJobRun {
        stack: "nope".into(),
        service: "j".into(),
        node: "n1".into(),
        scheduled_at: 1,
        manual: false,
        at: 1,
    });
    assert!(!r.is_ok());
    let r = state.apply(&Request::ClaimJobRun {
        stack: "s".into(),
        service: "j".into(),
        node: "ghost".into(),
        scheduled_at: 1,
        manual: false,
        at: 1,
    });
    assert!(!r.is_ok());
}

#[test]
fn a_run_goes_pending_running_then_finishes_once() {
    let mut state = with_stack();
    claim(&mut state, 600, false);
    let start = Request::StartJobRun {
        stack: "s".into(),
        service: "j".into(),
        id: 0,
        at: 610,
    };
    assert!(state.apply(&start).is_ok());
    assert_eq!(state.jobs["s.j"].runs[0].status, JobRunStatus::Running);
    assert_eq!(state.jobs["s.j"].runs[0].started_at, Some(610));
    assert!(finish(&mut state, 0, false).is_ok());
    let run = &state.jobs["s.j"].runs[0];
    assert_eq!(run.status, JobRunStatus::Failed);
    assert_eq!(run.exit_code, Some(3));
    assert_eq!(run.message.chars().count(), MAX_JOB_MESSAGE);
    // A late second report does not rewrite the outcome.
    assert!(finish(&mut state, 0, true).is_ok());
    assert_eq!(state.jobs["s.j"].runs[0].status, JobRunStatus::Failed);
    // Starting a finished run does nothing either.
    assert!(state.apply(&start).is_ok());
    assert_eq!(state.jobs["s.j"].runs[0].status, JobRunStatus::Failed);
    assert!(!finish(&mut state, 9, true).is_ok());
}

#[test]
fn a_tick_during_a_run_is_skipped_and_skips_do_not_pile_up() {
    let mut state = with_stack();
    claim(&mut state, 600, false);
    claim(&mut state, 660, false);
    claim(&mut state, 720, false);
    let job = &state.jobs["s.j"];
    assert_eq!(job.runs.len(), 2);
    assert_eq!(job.runs[0].status, JobRunStatus::Skipped);
    assert_eq!(job.runs[0].scheduled_at, 720);
    assert_eq!(job.runs[1].status, JobRunStatus::Pending);
    assert_eq!(job.last_scheduled, 720);
    assert!(job.latest_finished().is_none());
    finish(&mut state, 0, true);
    assert!(claim(&mut state, 780, false).is_ok());
    assert_eq!(state.jobs["s.j"].runs[0].status, JobRunStatus::Pending);
    assert_eq!(state.jobs["s.j"].runs[0].id, 3);
}

#[test]
fn a_manual_run_is_refused_while_one_is_active_and_leaves_the_cursor() {
    let mut state = with_stack();
    claim(&mut state, 600, false);
    assert!(!claim(&mut state, 650, true).is_ok());
    finish(&mut state, 0, true);
    assert!(claim(&mut state, 650, true).is_ok());
    assert_eq!(state.jobs["s.j"].last_scheduled, 600);
    assert_eq!(state.jobs["s.j"].runs[0].trigger, JobTrigger::Manual);
}

#[test]
fn only_the_newest_runs_are_kept() {
    let mut state = with_stack();
    for i in 0..(MAX_JOB_RUNS as i64 + 5) {
        assert!(claim(&mut state, 600 + 60 * i, false).is_ok());
        finish(&mut state, i as u64, true);
    }
    let job = &state.jobs["s.j"];
    assert_eq!(job.runs.len(), MAX_JOB_RUNS);
    assert_eq!(job.runs[0].id, MAX_JOB_RUNS as u64 + 4);
}

#[test]
fn removing_a_stack_or_a_job_forgets_its_history() {
    let mut state = with_stack();
    claim(&mut state, 600, false);
    state.apply(&Request::RemoveJob {
        stack: "s".into(),
        service: "j".into(),
    });
    assert!(state.jobs.is_empty());
    claim(&mut state, 600, false);
    state.apply(&Request::RemoveStack { name: "s".into() });
    assert!(state.jobs.is_empty());
}
