import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ConfirmProvider, ToastProvider } from '../../ds';
import { VolumeDetail } from './VolumeDetail';

vi.mock('../../state/store', () => ({
  useClusterState: () => ({
    stacks: { blog: {} },
    volumes: {
      'fast/db': { id: 'fast/db', generation: 3, primary: 'n0', replicas: { n0: 3 }, frozen: null, sync_refused: null, looks_empty: true },
    },
  }),
}));
vi.mock('../../auth/AuthContext', () => ({ useAuth: () => ({ isAdmin: true }) }));

const createVolumePlaceholder = vi.fn().mockResolvedValue({ node: 'n0' });
vi.mock('../../api/client', () => ({
  api: {
    createVolumePlaceholder: (...a: unknown[]) => createVolumePlaceholder(...a),
    getStack: () => Promise.resolve({ name: 'blog', requirements: { volumes: ['fast/db'] } }),
    inspectVolume: () => Promise.resolve({ node: 'n0', files: 0, bytes: 0, newest_file_at: null }),
  },
  ApiError: class ApiError extends Error {},
}));

describe('VolumeDetail', () => {
  it('shows the empty volume and creates the placeholder after confirming', async () => {
    render(
      <MemoryRouter initialEntries={['/storage/drives/fast/db']}>
        <ToastProvider>
          <ConfirmProvider>
            <Routes>
              <Route path="/storage/drives/:name/*" element={<VolumeDetail />} />
            </Routes>
          </ConfirmProvider>
        </ToastProvider>
      </MemoryRouter>,
    );
    expect(screen.getByText('fast/db looks empty')).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'blog' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create placeholder file' }));
    expect(createVolumePlaceholder).not.toHaveBeenCalled();
    await screen.findByText('Create .clouduler-placeholder in fast/db?');
    fireEvent.click(screen.getByRole('button', { name: 'Create placeholder' }));
    await waitFor(() => expect(createVolumePlaceholder).toHaveBeenCalledWith('fast', 'db'));
  });
});
