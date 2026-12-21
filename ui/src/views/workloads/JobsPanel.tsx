import { useCallback, useEffect, useState } from 'react';
import { api, ApiError } from '../../api/client';
import type { JobRun, JobSummary } from '../../api/types';
import { Button, HelpTip, Panel, StatusBadge, Tag, useToast, type Status } from '../../ds';
import { relativeTime } from '../../lib/format';

const BADGE: Record<JobRun['status'], { status: Status; label: string }> = {
  pending: { status: 'updating', label: 'Queued' },
  running: { status: 'updating', label: 'Running' },
  succeeded: { status: 'healthy', label: 'Succeeded' },
  failed: { status: 'failed', label: 'Failed' },
  skipped: { status: 'stopped', label: 'Skipped' },
};

/** The run to show: the newest one that is going or finished (a skip is only noise). */
export function lastRun(runs: JobRun[]): JobRun | undefined {
  return runs.find((r) => r.status !== 'skipped');
}

/** Whether a stack file has a scheduled service, so other stacks never ask. */
export const hasSchedule = (spec: string) => /^\s+schedule:/m.test(spec);

export function JobsPanel({ stack, isAdmin }: { stack: string; isAdmin: boolean }) {
  const [jobs, setJobs] = useState<JobSummary[] | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const toast = useToast();

  const load = useCallback(() => api.listJobs(stack).then(setJobs).catch(() => {}), [stack]);
  useEffect(() => {
    load();
    const t = window.setInterval(load, 10_000);
    return () => window.clearInterval(t);
  }, [load]);

  if (!jobs || jobs.length === 0) return null;

  const run = async (service: string) => {
    setBusy(service);
    try {
      await api.runJob(stack, service);
      await load();
    } catch (e) {
      toast(`Could not run ${service}`, { tone: 'danger', body: e instanceof ApiError ? e.message : undefined });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Panel
      title={
        <>
          Scheduled
          <HelpTip>
            Runs a container, or a service action, on a cron schedule. A tick that arrives while the previous run is still going is skipped. After a restart, a missed tick runs only if it is recent.
          </HelpTip>
        </>
      }
    >
      <div className="sec">
        {jobs.map((j) => {
          const last = lastRun(j.runs);
          const active = j.runs.some((r) => r.status === 'pending' || r.status === 'running');
          return (
            <div key={j.service} className="row">
              <strong>{j.service}</strong>
              <Tag>{j.cron}</Tag>
              {j.timezone && <Tag>{j.timezone}</Tag>}
              {j.action && <Tag>{`action ${j.action}`}</Tag>}
              {last ? (
                <>
                  <StatusBadge status={BADGE[last.status].status} label={BADGE[last.status].label} />
                  <span className="sub" title={last.message || undefined}>
                    {relativeTime(last.finished_at ?? last.started_at ?? last.queued_at)}
                    {last.status === 'failed' && last.message ? `: ${last.message}` : ''}
                  </span>
                </>
              ) : (
                <span className="sub">No run yet</span>
              )}
              {j.next_run != null && <span className="sub">{`next ${relativeTime(j.next_run)}`}</span>}
              {isAdmin && (
                <Button icon="play" loading={busy === j.service} disabled={active} onClick={() => run(j.service)}>
                  Run now
                </Button>
              )}
            </div>
          );
        })}
      </div>
    </Panel>
  );
}
