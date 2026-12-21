// Maps the API's own state vocabularies onto the ds StatusBadge: one icon, one
// color and one word per state, so every screen says the same thing.

import type { Status } from '../ds/StatusBadge';
import type { InstanceState, NodeState, VolumeState } from '../api/types';

export interface StatusView {
  status: Status;
  label: string;
}

export function instanceStatus(i: Pick<InstanceState, 'state' | 'health'>): StatusView {
  switch (i.state) {
    case 'running':
      if (i.health === 'unhealthy') return { status: 'degraded', label: 'Unhealthy' };
      if (i.health === 'starting') return { status: 'updating', label: 'Starting' };
      return { status: 'running', label: 'Running' };
    case 'pulling':
      return { status: 'updating', label: 'Pulling' };
    case 'restarting':
      return { status: 'updating', label: 'Restarting' };
    case 'stopping':
      return { status: 'updating', label: 'Stopping' };
    case 'exited':
      return { status: 'failed', label: 'Failed' };
    case 'pending_placement':
      return { status: 'failed', label: 'Unplaced' };
    case 'idle':
      // A scheduled job between runs.
      return { status: 'healthy', label: 'Idle' };
    case 'stopped':
      return { status: 'stopped', label: 'Stopped' };
    case 'unknown':
    default:
      // Another node's container: nothing to inspect it with from here, which
      // is not the same as stopped.
      return { status: 'degraded', label: 'Unknown' };
  }
}

export function nodeStatus(node: Pick<NodeState, 'availability'>, unreachable: boolean): StatusView {
  // Down on purpose: drained (or decommissioned) nodes are expected to be offline.
  if (unreachable && node.availability !== 'active') return { status: 'stopped', label: 'Drained · offline' };
  if (unreachable) return { status: 'unreachable', label: 'Unreachable' };
  if (node.availability === 'drain') return { status: 'degraded', label: 'Draining' };
  if (node.availability === 'decommissioned') return { status: 'stopped', label: 'Decommissioned' };
  return { status: 'healthy', label: 'Healthy' };
}

/** Replica nodes whose copy is older than the volume's generation. A node that no longer
 *  implements the drive keeps a stale replica entry that nothing syncs (a served drive's
 *  non-servers, say), so it is not behind: the server skips it too (`replicas_behind`).
 *  Without `nodes` every entry counts. */
export function behindNodes(
  v: Pick<VolumeState, 'id' | 'replicas' | 'generation'>,
  nodes?: Record<string, Pick<NodeState, 'drives'>>,
): string[] {
  const drive = v.id.split('/')[0];
  return Object.entries(v.replicas)
    .filter(([n, g]) => g < v.generation && (!nodes || Object.prototype.hasOwnProperty.call(nodes[n]?.drives ?? {}, drive)))
    .map(([n]) => n);
}

export function volumeStatus(
  v: Pick<VolumeState, 'id' | 'frozen' | 'sync_refused' | 'looks_empty' | 'replicas' | 'generation'>,
  nodes?: Record<string, Pick<NodeState, 'drives'>>,
): StatusView {
  if (v.sync_refused) return { status: 'failed', label: 'Sync refused' };
  if (v.frozen) return { status: 'stopped', label: 'Frozen' };
  if (v.looks_empty) return { status: 'degraded', label: 'Looks empty' };
  if (behindNodes(v, nodes).length > 0) return { status: 'updating', label: 'Syncing' };
  return { status: 'healthy', label: 'In sync' };
}

/** A backup or restore run's state. */
export function runStatus(state: 'running' | 'ok' | 'failed' | 'pending'): StatusView {
  switch (state) {
    case 'running':
      return { status: 'updating', label: 'Running' };
    case 'ok':
      return { status: 'healthy', label: 'Succeeded' };
    case 'failed':
      return { status: 'failed', label: 'Failed' };
    default:
      return { status: 'stopped', label: 'Pending' };
  }
}

/** A terraform run's outcome. */
export function terraformRunStatus(outcome: 'running' | 'succeeded' | 'failed'): StatusView {
  switch (outcome) {
    case 'running':
      return { status: 'updating', label: 'Running' };
    case 'succeeded':
      return { status: 'healthy', label: 'Succeeded' };
    default:
      return { status: 'failed', label: 'Failed' };
  }
}

/** Rolls a stack's instance states up to one badge: any failure wins, then
 *  anything not yet settled, then all running. */
export function rollupStatus(states: Status[]): Status {
  if (states.length === 0) return 'stopped';
  if (states.includes('failed') || states.includes('unreachable')) return 'failed';
  if (states.includes('degraded')) return 'degraded';
  if (states.includes('updating')) return 'updating';
  if (states.every((s) => s === 'stopped')) return 'stopped';
  return 'running';
}
