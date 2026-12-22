import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ConfirmProvider, ToastProvider } from '../ds';
import { UpdateBanner } from './UpdateBanner';
import type { ClusterState } from '../api/types';

vi.mock('../auth/AuthContext', () => ({ useAuth: () => ({ isAdmin: true }) }));
vi.mock('../state/store', () => ({
  useClusterState: () =>
    ({
      nodes: { a: { version: '0.29.0' } },
      configs: { _clouduler_self_update_check: { content: btoa(JSON.stringify({ tag: 'v0.30.0' })) } },
    }) as unknown as ClusterState,
}));

const api = vi.hoisted(() => ({ selfUpdateReleases: vi.fn(), startSelfUpdate: vi.fn() }));
vi.mock('../api/client', () => ({ ApiError: class extends Error {}, api }));

describe('UpdateBanner', () => {
  beforeEach(() => {
    sessionStorage.clear();
    Object.values(api).forEach((m) => m.mockReset());
  });

  it('shows the release notes of the offered tag in the confirm dialog', async () => {
    api.selfUpdateReleases.mockResolvedValue({ tags: ['v0.30.0'], notes: { 'v0.30.0': '- Add a thing' } });
    render(
      <ToastProvider>
        <ConfirmProvider>
          <UpdateBanner />
        </ConfirmProvider>
      </ToastProvider>,
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Update all nodes' }));
    expect(await screen.findByText('v0.30.0 notes')).toBeInTheDocument();
    expect(screen.getByText('- Add a thing')).toBeInTheDocument();
  });

  it('still asks when the notes cannot be loaded', async () => {
    api.selfUpdateReleases.mockRejectedValue(new Error('x'));
    render(
      <ToastProvider>
        <ConfirmProvider>
          <UpdateBanner />
        </ConfirmProvider>
      </ToastProvider>,
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Update all nodes' }));
    expect(await screen.findByText('Update to v0.30.0?')).toBeInTheDocument();
    expect(screen.queryByText('v0.30.0 notes')).toBeNull();
  });
});
