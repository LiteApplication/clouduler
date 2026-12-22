//! `/api/logging/status`: how log shipping is doing on the node that answers.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};

use crate::auth::Identity;
use crate::log_ship::{stats, LogShipStatus};
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/logging/status", get(status))
}

async fn status(_identity: Identity, State(state): State<AppState>) -> Json<LogShipStatus> {
    Json(stats().status(&state.node_name))
}
