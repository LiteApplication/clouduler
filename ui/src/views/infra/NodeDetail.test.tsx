import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { ConfirmProvider, ToastProvider } from '../../ds';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NodeDetail } from './NodeDetail';
import { ConfigDraftProvider } from '../config/draft';
import type { ClusterConfig, ClusterState } from '../../api/types';

const cluster: ClusterState = {
  nodes: {
    n1: { name: 'n1', role: 'manager', rpc_addr: '10.10.0.1:7373', drives: { fast: '/srv/fast' }, availability: 'active', labels: {}, egress_networks: [], networks: ['internal'], open_ports: {}, arch: 'x86_64', binary_hash: '', node_pubkey: null, memory_total_bytes: 0 },
  },
  stacks: {},
  assignments: {},
  volumes: {},
  configs: {},
  secrets: {},
  certificates: {},
  dns_records: {},
  cert_status: {},
  dns_status: {},
  unreachable: [],
  drive_health: {},
  removed: [],
  wrapped_keys: {},
  cluster_config: null,
  emergency_stacks: [],
  prioritized: [],
  restic_destinations: {},
  restic_targets: {},
  restic_runs: {},
  restore_requests: {},
  instance_updates: {},
  terraform_modules: {},
  terraform_states: {},
  terraform_runs: {},
  terraform_requests: {},
  terraform_applied: {},
  overlay: null,
  version: 1,
};

const clusterConfig: ClusterConfig = {
  auth: { api_keys: true, session_ttl: '12h', oidc: null },
  backup: null,
  dns: null,
  mcp: { enabled: true },
  cluster: { name: 'test', network: 'internal' },
  data_dir: '/var/lib/clouduler',
  drives: { fast: { sync_interval: '5m', mode: 'replicated', served_by: [] } },
  failover: { fence_timeout: '15s', node_timeout: '30s', probe_interval: '5s', stop_grace: '30s', shutdown_push_timeout: '15m', move_crash_looping: false },
  networks: { internal: { type: 'private', subnet: '10.10.0.0/24', domain: null } },
  nodes: {
    n1: {
      id: '3b0f6c4a-3d3f-4a8e-9b8b-2c1e6a2a9f01',
      role: 'manager',
      network: { internal: '10.10.0.1' },
      drives: { fast: '/srv/fast' },
      rpc_port: 7373,
      data_dir: null,
      docker_data_dir: null,
      generate_secret_key: null,
      last_resort: false,
    },
  },
  proxy: { acme: { enabled: false }, enabled: true, http_port: 80, https_port: 443, dns_publish: 'all-nodes' },
  secrets: {
    generate_if_missing: true,
    key_file: '/etc/clouduler/secrets.key',
    node_key_file: '/etc/clouduler/node.key',
  },
  web: { address: 'cloud', backend_port: 8444, network: 'internal', port: 8443, through_proxy: true },
  cloudflare: null,
  self_update: null,
};

vi.mock('../../state/store', () => ({
  useClusterState: () => cluster,
}));

let isAdmin = true;
vi.mock('../../auth/AuthContext', () => ({
  useAuth: () => ({ isAdmin, identity: { subject: 'test', username: 'test', role: isAdmin ? 'admin' : 'viewer' }, loading: false }),
}));

const getNode = vi.fn();
const getConfiguration = vi.fn();
const validateConfiguration = vi.fn();
const applyConfiguration = vi.fn();
const restartNode = vi.fn();
const restartNodeDocker = vi.fn();

vi.mock('../../api/client', () => ({
  api: {
    getNode: (...args: unknown[]) => getNode(...args),
    getConfiguration: (...args: unknown[]) => getConfiguration(...args),
    validateConfiguration: (...args: unknown[]) => validateConfiguration(...args),
    applyConfiguration: (...args: unknown[]) => applyConfiguration(...args),
    restartNode: (...args: unknown[]) => restartNode(...args),
    restartNodeDocker: (...args: unknown[]) => restartNodeDocker(...args),
    setAvailability: vi.fn(),
    removeNode: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
  nodeLogsUrl: (n: string) => `/api/nodes/${n}/logs`,
}));

function renderNodeDetail() {
  return render(
    <MemoryRouter initialEntries={['/nodes/n1']}>
      <ToastProvider>
        <ConfirmProvider>
          <ConfigDraftProvider>
            <Routes>
              <Route path="/nodes/:name" element={<NodeDetail />} />
            </Routes>
          </ConfigDraftProvider>
        </ConfirmProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
}

describe('NodeDetail configuration section', () => {
  beforeEach(() => {
    isAdmin = true;
    getNode.mockResolvedValue({
      name: 'n1',
      role: 'manager',
      availability: 'active',
      reachable: true,
      drives: ['fast'],
      container_count: 0,
      usage: { local: false, cpu_count: 0, load_1m: 0, memory_total_bytes: 0, memory_used_bytes: 0, uptime_seconds: 0 },
    });
    getConfiguration.mockResolvedValue(clusterConfig);
  });

  it('shows the node config read-only with an Edit link, admin only', async () => {
    renderNodeDetail();
    await waitFor(() => expect(screen.getByText('manager')).toBeInTheDocument());
    expect(screen.getByText('10.10.0.1')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /edit/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /save/i })).not.toBeInTheDocument();
  });

  it('lists the GPUs the node reported, and warns when docker has no nvidia runtime', async () => {
    cluster.nodes.n1.gpus = {
      nvidia_devices: ['/dev/nvidia0'],
      nvidia: [{ index: 0, uuid: 'GPU-abc', name: 'RTX 3090' }],
      nvidia_runtime: false,
      nvidia_hook: null,
      render_nodes: [{ path: '/dev/dri/renderD128', driver: 'i915' }],
      dev_paths: [],
    };
    try {
      renderNodeDetail();
      await waitFor(() => expect(screen.getByText('0: RTX 3090')).toBeInTheDocument());
      expect(screen.getByText('GPU-abc')).toBeInTheDocument();
      expect(screen.getByText('/dev/dri/renderD128')).toBeInTheDocument();
      expect(screen.getByText(/no NVIDIA container toolkit binary/i)).toBeInTheDocument();
    } finally {
      delete cluster.nodes.n1.gpus;
    }
  });

  it('shows no GPU panel for a node without GPUs', async () => {
    renderNodeDetail();
    await waitFor(() => expect(screen.getByText('manager')).toBeInTheDocument());
    expect(screen.queryByText('GPUs')).not.toBeInTheDocument();
  });

  it('hides the Edit link for a viewer', async () => {
    isAdmin = false;
    renderNodeDetail();
    await waitFor(() => expect(screen.getByText('manager')).toBeInTheDocument());
    expect(screen.queryByRole('link', { name: /edit/i })).not.toBeInTheDocument();
  });

  it('links Edit to the node tab in Settings', async () => {
    renderNodeDetail();
    const link = await screen.findByRole('link', { name: /edit/i });
    expect(link).toHaveAttribute('href', '/settings/nodes/n1');
    expect(screen.queryByLabelText(/rpc port/i)).not.toBeInTheDocument();
  });
});

describe('NodeDetail restart buttons', () => {
  const detail = (over: Record<string, unknown> = {}, usage: Record<string, unknown> = {}) => ({
    name: 'n1',
    role: 'manager',
    availability: 'active',
    reachable: true,
    drives: ['fast'],
    container_count: 0,
    restart_breaks_quorum: false,
    usage: { local: true, cpu_count: 0, load_1m: 0, memory_total_bytes: 0, memory_used_bytes: 0, uptime_seconds: 0, docker_connected: true, ...usage },
    ...over,
  });

  beforeEach(() => {
    isAdmin = true;
    restartNode.mockReset().mockResolvedValue(undefined);
    restartNodeDocker.mockReset().mockResolvedValue(undefined);
    getConfiguration.mockResolvedValue(clusterConfig);
    getNode.mockReset().mockResolvedValue(detail());
  });

  it('hides both buttons from a viewer', async () => {
    isAdmin = false;
    renderNodeDetail();
    await waitFor(() => expect(screen.getByText('manager')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Restart docker' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Restart clouduler' })).not.toBeInTheDocument();
  });

  it('restarts the daemon after a plain confirm when quorum is safe', async () => {
    renderNodeDetail();
    await userEvent.click(await screen.findByRole('button', { name: 'Restart clouduler' }));
    expect(screen.queryByText(/loses quorum/i)).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: 'Restart clouduler on n1' }));
    await waitFor(() => expect(restartNode).toHaveBeenCalledWith('n1'));
    expect(await screen.findByText('Restarting clouduler on n1')).toBeInTheDocument();
  });

  it('warns strongly but still allows the restart when it would lose quorum', async () => {
    getNode.mockResolvedValue(detail({ restart_breaks_quorum: true }));
    renderNodeDetail();
    await waitFor(() => expect(getNode).toHaveBeenCalled());
    await userEvent.click(await screen.findByRole('button', { name: 'Restart clouduler' }));
    expect(await screen.findByText(/loses quorum during this restart/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Restart n1 anyway' }));
    await waitFor(() => expect(restartNode).toHaveBeenCalledWith('n1'));
  });

  it('does not call the api when the confirm is cancelled', async () => {
    renderNodeDetail();
    await userEvent.click(await screen.findByRole('button', { name: 'Restart docker' }));
    await userEvent.click(await screen.findByRole('button', { name: /cancel/i }));
    expect(restartNodeDocker).not.toHaveBeenCalled();
  });

  it('shows progress after a docker restart, then reports success once docker reconnects', async () => {
    renderNodeDetail();
    await userEvent.click(await screen.findByRole('button', { name: 'Restart docker' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Restart docker on n1' }));
    await waitFor(() => expect(restartNodeDocker).toHaveBeenCalledWith('n1'));
    expect(await screen.findByText('Restarting docker on n1')).toBeInTheDocument();
    // First poll sees docker down, a later one sees it back.
    getNode.mockResolvedValue(detail({}, { docker_connected: false }));
    await new Promise((r) => setTimeout(r, 2300));
    getNode.mockResolvedValue(detail());
    expect(await screen.findByText('Docker on n1 is back.', {}, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText('Restarting docker on n1')).not.toBeInTheDocument();
  }, 20_000);

  it('shows the error and no progress when the restart request fails', async () => {
    restartNodeDocker.mockRejectedValue(new Error('no systemd'));
    renderNodeDetail();
    await userEvent.click(await screen.findByRole('button', { name: 'Restart docker' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Restart docker on n1' }));
    await waitFor(() => expect(restartNodeDocker).toHaveBeenCalled());
    expect(screen.queryByText('Restarting docker on n1')).not.toBeInTheDocument();
  });
});
