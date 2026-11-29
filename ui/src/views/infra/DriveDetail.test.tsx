import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DriveNodeStatus, DriveStatus } from '../../api/types';
import { ConfirmProvider, ToastProvider } from '../../ds';
import { DriveDetail } from './DriveDetail';

let drive: DriveStatus;

vi.mock('../../state/store', () => ({
  useClusterState: () => ({ volumes: {}, restic_targets: {}, restic_destinations: {} }),
}));
vi.mock('../../auth/AuthContext', () => ({ useAuth: () => ({ isAdmin: true }) }));
vi.mock('./Storage', () => ({ useDrives: () => ({ drives: [drive], error: null }) }));

const resolveDrive = vi.fn();
const failbackDrive = vi.fn();
const setDriveOverride = vi.fn();
const clearDriveOverride = vi.fn();
const recoverDrive = vi.fn();
vi.mock('../../api/client', () => ({
  api: {
    resolveDrive: (...a: unknown[]) => resolveDrive(...a),
    failbackDrive: (...a: unknown[]) => failbackDrive(...a),
    setDriveOverride: (...a: unknown[]) => setDriveOverride(...a),
    clearDriveOverride: (...a: unknown[]) => clearDriveOverride(...a),
    recoverDrive: (...a: unknown[]) => recoverDrive(...a),
  },
  ApiError: class ApiError extends Error {},
}));

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/storage/drives/fast']}>
      <ToastProvider>
        <ConfirmProvider>
          <Routes>
            <Route path="/storage/drives/:name" element={<DriveDetail />} />
          </Routes>
        </ConfirmProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
}

function healthy(node: string): DriveNodeStatus {
  return {
    node, reachable: true, failed: null, state: 'healthy', reason: null, since: null, source: 'watcher',
    watcher_state: 'healthy', override_mode: null, held: [], escalates_at: null, fs_warnings: [],
  };
}

const base: DriveStatus = {
  name: 'fast',
  mode: 'served',
  served_by: ['n0', 'n1'],
  active_server: 'n1',
  sync_interval: '15m',
  failback: 'manual',
  served: { holder: 'n1', epoch: 2, handover_to: null, conflict: null, failback_blocked: null },
  nodes: [healthy('n0'), healthy('n1')],
};

describe('DriveDetail filesystem warnings', () => {
  it('shows a warning banner and a badge with the reasons', () => {
    drive = {
      ...base,
      nodes: [
        { ...healthy('n0'), fs_warnings: ['/srv/fast/media is a separate filesystem mounted inside the drive root /srv/fast'] },
        healthy('n1'),
      ],
    };
    renderPage();
    expect(screen.getByText(/fast spans more than one filesystem on n0/)).toBeInTheDocument();
    expect(screen.getAllByText(/separate filesystem mounted inside/).length).toBeGreaterThan(0);
    expect(screen.getByText('layout')).toBeInTheDocument();
  });

  it('shows nothing when no node reports a warning', () => {
    drive = base;
    renderPage();
    expect(screen.queryByText(/spans more than one filesystem/)).not.toBeInTheDocument();
  });
});

describe('DriveDetail served drive', () => {
  beforeEach(() => {
    resolveDrive.mockReset().mockResolvedValue(undefined);
    failbackDrive.mockReset().mockResolvedValue(undefined);
    setDriveOverride.mockReset().mockResolvedValue(undefined);
    clearDriveOverride.mockReset().mockResolvedValue(undefined);
    drive = base;
  });

  it('shows the fail back button and posts the request', async () => {
    renderPage();
    expect(screen.getByText('Holder')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Fail back now' }));
    await waitFor(() => expect(failbackDrive).toHaveBeenCalledWith('fast'));
  });

  it('shows a conflict banner instead and resolves after confirming', async () => {
    drive = { ...base, served: { ...base.served!, conflict: { holder: 'n1', other: 'n0', reason: 'both written', at: 0 } } };
    renderPage();
    expect(screen.getByText(/were both changed while they were apart/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Fail back now' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Keep n0' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Keep n0', hidden: false }, { timeout: 2000 }).catch(() => screen.getAllByRole('button', { name: 'Keep n0' })[1]));
    await waitFor(() => expect(resolveDrive).toHaveBeenCalledWith('fast', 'n0'));
  });
});

describe('DriveDetail drive health', () => {
  const paused: DriveNodeStatus = {
    ...healthy('n1'),
    state: 'paused',
    watcher_state: 'paused',
    reason: 'drive I/O stalled',
    since: 1_700_000_000,
    held: [{ instance: 'blog.db.0', reason: 'held: drive fast is paused on n1' }],
  };

  beforeEach(() => {
    setDriveOverride.mockReset().mockResolvedValue(undefined);
    clearDriveOverride.mockReset().mockResolvedValue(undefined);
  });

  it('shows a banner with the reason and the held instances for a paused drive', () => {
    drive = { ...base, nodes: [healthy('n0'), paused] };
    renderPage();
    expect(screen.getByText('fast is paused on n1')).toBeInTheDocument();
    expect(screen.getAllByText(/drive I\/O stalled/).length).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: 'blog.db.0' })).toBeInTheDocument();
  });

  it('shows no banner while every node is healthy', () => {
    drive = base;
    renderPage();
    expect(screen.queryByText(/ is paused on /)).not.toBeInTheDocument();
    expect(screen.queryByText(/ has failed on /)).not.toBeInTheDocument();
  });

  it('forces a state only after confirming', async () => {
    drive = { ...base, nodes: [healthy('n0'), paused] };
    renderPage();
    fireEvent.click(screen.getAllByRole('button', { name: 'Force healthy' })[1]);
    expect(setDriveOverride).not.toHaveBeenCalled();
    await screen.findByText('Force healthy for fast on n1?');
    fireEvent.click(screen.getAllByRole('button', { name: 'Force healthy' }).at(-1)!);
    await waitFor(() => expect(setDriveOverride).toHaveBeenCalledWith('fast', 'n1', 'force_healthy'));
  });

  it('offers to clear an override that is in force', async () => {
    drive = {
      ...base,
      nodes: [healthy('n0'), { ...paused, source: 'operator', override_mode: 'force_paused' }],
    };
    renderPage();
    // Only n0 (no override) still offers Pause; n1 already has it forced.
    expect(screen.getAllByRole('button', { name: 'Pause' })).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Clear override' }));
    await screen.findByText('Clear the override on fast on n1?');
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear override' }).at(-1)!);
    await waitFor(() => expect(clearDriveOverride).toHaveBeenCalledWith('fast', 'n1'));
  });

  it('counts down to the automatic escalation of a paused drive', () => {
    const in10m = Math.floor(Date.now() / 1000) + 600;
    drive = { ...base, nodes: [healthy('n0'), { ...paused, escalates_at: in10m }] };
    renderPage();
    expect(screen.getByText(/marked failed automatically: in 10 minutes/)).toBeInTheDocument();
  });

  it('shows no countdown without a deadline', () => {
    drive = { ...base, nodes: [healthy('n0'), paused] };
    renderPage();
    expect(screen.queryByText(/marked failed automatically/)).not.toBeInTheDocument();
  });

  it('offers Recover only for drives that are not plainly healthy', () => {
    drive = { ...base, nodes: [healthy('n0'), paused] };
    renderPage();
    expect(screen.getAllByRole('button', { name: 'Recover' })).toHaveLength(1);
  });

  it('recovers after confirming and reports success', async () => {
    recoverDrive.mockReset().mockResolvedValue({ recovered: true, reason: null, state: 'healthy' });
    drive = { ...base, nodes: [healthy('n0'), { ...paused, state: 'failed', watcher_state: 'failed' }] };
    renderPage();
    fireEvent.click(screen.getByRole('button', { name: 'Recover' }));
    expect(recoverDrive).not.toHaveBeenCalled();
    await screen.findByText('Recover fast on n1?');
    fireEvent.click(screen.getAllByRole('button', { name: 'Recover' }).at(-1)!);
    await waitFor(() => expect(recoverDrive).toHaveBeenCalledWith('fast', 'n1'));
    expect(await screen.findByText('recovered')).toBeInTheDocument();
  });

  it('keeps the state and shows why when verification fails', async () => {
    recoverDrive
      .mockReset()
      .mockResolvedValue({ recovered: false, reason: 'verification probe 1 failed: drive folder gone', state: 'paused' });
    drive = { ...base, nodes: [healthy('n0'), paused] };
    renderPage();
    fireEvent.click(screen.getByRole('button', { name: 'Recover' }));
    await screen.findByText('Recover fast on n1?');
    fireEvent.click(screen.getAllByRole('button', { name: 'Recover' }).at(-1)!);
    expect(await screen.findByText('refused')).toBeInTheDocument();
    expect(screen.getAllByText(/drive folder gone/).length).toBeGreaterThan(0);
  });
});
