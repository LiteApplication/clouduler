import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../../ds';
import { JobsPanel, hasSchedule, lastRun } from './JobsPanel';
import type { JobRun, JobSummary } from '../../api/types';

const listJobs = vi.fn();
const runJob = vi.fn();
vi.mock('../../api/client', () => ({
  ApiError: class extends Error {},
  api: { listJobs: (...a: unknown[]) => listJobs(...a), runJob: (...a: unknown[]) => runJob(...a) },
}));

const run = (id: number, status: JobRun['status'], over: Partial<JobRun> = {}): JobRun => ({
  id,
  trigger: 'schedule',
  scheduled_at: 0,
  node: 'n1',
  status,
  queued_at: 0,
  started_at: 0,
  finished_at: 0,
  exit_code: null,
  message: '',
  ...over,
});
const job = (runs: JobRun[]): JobSummary => ({ service: 'nightly', cron: '0 3 * * *', timezone: 'Europe/Paris', action: null, next_run: null, runs });

const panel = (isAdmin = true) =>
  render(
    <ToastProvider>
      <JobsPanel stack="s" isAdmin={isAdmin} />
    </ToastProvider>,
  );

beforeEach(() => {
  listJobs.mockReset();
  runJob.mockReset().mockResolvedValue(undefined);
});

describe('hasSchedule', () => {
  it('spots a schedule key and nothing else', () => {
    expect(hasSchedule('services:\n  a:\n    x-clouduler:\n      schedule:\n        cron: "* * * * *"\n')).toBe(true);
    expect(hasSchedule('services:\n  a:\n    image: x\n')).toBe(false);
  });
});

describe('lastRun', () => {
  it('ignores a skipped run', () => {
    expect(lastRun([run(3, 'skipped'), run(2, 'failed')])?.id).toBe(2);
  });
});

describe('JobsPanel', () => {
  it('shows the schedule and how the last run went', async () => {
    listJobs.mockResolvedValue([job([run(2, 'failed', { message: 'exit 3' })])]);
    panel();
    expect(await screen.findByText('nightly')).toBeTruthy();
    expect(screen.getByText('0 3 * * *')).toBeTruthy();
    expect(screen.getByText('Failed')).toBeTruthy();
    expect(screen.getByText(/exit 3/)).toBeTruthy();
  });

  it('runs a job now and refreshes', async () => {
    listJobs.mockResolvedValue([job([run(1, 'succeeded')])]);
    panel();
    await userEvent.click(await screen.findByRole('button', { name: /Run now/ }));
    await waitFor(() => expect(runJob).toHaveBeenCalledWith('s', 'nightly'));
    expect(listJobs.mock.calls.length).toBeGreaterThan(1);
  });

  it('cannot run a job that is already going, or for a non-admin', async () => {
    listJobs.mockResolvedValue([job([run(1, 'running')])]);
    const { unmount } = panel();
    const button = await screen.findByRole('button', { name: /Run now/ });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    unmount();
    listJobs.mockResolvedValue([job([run(1, 'succeeded')])]);
    panel(false);
    await screen.findByText('nightly');
    expect(screen.queryByRole('button', { name: /Run now/ })).toBeNull();
  });

  it('renders nothing for a stack without a schedule', async () => {
    listJobs.mockResolvedValue([]);
    const { container } = panel();
    await waitFor(() => expect(listJobs).toHaveBeenCalled());
    expect(container.textContent).toBe('');
  });
});
