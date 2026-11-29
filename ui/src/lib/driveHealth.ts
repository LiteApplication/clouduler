// How the cluster treats a drive on a node, mirroring `ClusterState::drive_health`
// in cl-raft: an operator override wins over the node's watcher until cleared.

import type { ClusterState, DriveHealthState, DriveOverride } from '../api/types';

const OVERRIDE_STATE: Record<DriveOverride, DriveHealthState> = {
  force_healthy: 'healthy',
  force_paused: 'paused',
  force_failed: 'failed',
};

/** The state placement acts on for `drive` on `node`. */
export function effectiveDriveState(
  cluster: Pick<ClusterState, 'drive_health'>,
  node: string,
  drive: string,
): DriveHealthState {
  const record = cluster.drive_health?.[node]?.[drive];
  if (!record) return 'healthy';
  return record.override_mode ? OVERRIDE_STATE[record.override_mode] : record.state;
}

export const OVERRIDE_LABEL: Record<DriveOverride, string> = {
  force_healthy: 'Force healthy',
  force_paused: 'Pause',
  force_failed: 'Mark failed',
};
