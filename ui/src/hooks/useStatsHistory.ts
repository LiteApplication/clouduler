// A container's live stats as a rolling client-side history for sparklines.
// The server only streams the latest sample (`/api/instances/:id/stats`, event
// `stats`), so history starts when the page opens.

import { useEffect, useRef } from 'react';
import { useEventSource } from './useEventSource';
import type { InstanceStatsSample } from '../api/types';

export const STATS_RING = 120;

export function useStatsHistory(instanceId: string | null, enabled = true) {
  const { items, connected } = useEventSource<InstanceStatsSample>(
    instanceId ? `/api/instances/${encodeURIComponent(instanceId)}/stats` : null,
    { limit: STATS_RING, enabled, events: ['stats'] },
  );
  // Samples carry no timestamp, so note when each one arrives to turn deltas into per-second rates.
  const arrivals = useRef<Map<InstanceStatsSample, number>>(new Map());
  const now = Date.now();
  for (const it of items) if (!arrivals.current.has(it)) arrivals.current.set(it, now);
  useEffect(() => {
    const live = new Set(items);
    for (const k of arrivals.current.keys()) if (!live.has(k)) arrivals.current.delete(k);
  }, [items]);
  const times = items.map((s) => arrivals.current.get(s) ?? now);
  const latest = items.length > 0 ? items[items.length - 1] : null;
  return {
    samples: items,
    latest,
    connected,
    cpu: items.map((s) => s.cpu_percent),
    memory: items.map((s) => s.memory_used_bytes),
    /** Bytes per second, derived from the cumulative counters and sample arrival times. */
    netRx: rates(items.map((s) => s.network_rx_bytes), times),
    netTx: rates(items.map((s) => s.network_tx_bytes), times),
    ioRead: rates(items.map((s) => s.io_read_bytes), times),
    ioWrite: rates(items.map((s) => s.io_write_bytes), times),
  };
}

function rates(cumulative: number[], times: number[]): number[] {
  return cumulative.slice(1).map((v, i) => {
    const dt = Math.max(1, times[i + 1] - times[i]) / 1000;
    return Math.max(0, v - cumulative[i]) / dt;
  });
}
