// /nodes/:name: one node's health, resources, config and logs, plus the
// drain / activate / retire actions.

import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, ApiError, nodeLogsUrl } from '../../api/client';
import type { NodeAddress, NodeDetail as NodeDetailT, NodeLogLine } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Banner, Button, ContainerRow, Icon, LogView, Meter, PageHeader, Panel, KV, StatusBadge, Tag, useConfirm, useToast, type LogViewLine } from '../../ds';
import { useEventSource } from '../../hooks/useEventSource';
import { cpuPercent, memPercent } from '../../hooks/useNodeMetrics';
import { formatBytes, formatUptime } from '../../lib/format';
import { instanceStatus, nodeStatus } from '../../lib/status';
import { useInstances } from '../../state/instancesStore';
import { useClusterState } from '../../state/store';
import { useConfigDraft } from '../config/draft';

type RestartKind = 'daemon' | 'docker';

const RESTART_POLL_MS = 2000;
const RESTART_TIMEOUT_MS: Record<RestartKind, number> = { daemon: 180_000, docker: 120_000 };
/** Without a start time or a down reading to wait for, a node that answers this long after the request counts as back. */
const RESTART_SETTLE_MS = 20_000;

export function NodeDetail() {
  const { name = '' } = useParams();
  const navigate = useNavigate();
  const cluster = useClusterState();
  const instances = useInstances();
  const { isAdmin } = useAuth();
  const confirm = useConfirm();
  const toast = useToast();
  const [detail, setDetail] = useState<NodeDetailT | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [restarting, setRestarting] = useState<RestartKind | null>(null);
  const { draft } = useConfigDraft();
  // The restart watcher outlives renders: it reads the freshest cluster state and stops on unmount.
  const clusterRef = useRef(cluster);
  clusterRef.current = cluster;
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    const load = () =>
      api
        .getNode(name)
        .then((d) => !cancelled && setDetail(d))
        .catch((e) => !cancelled && setError(e instanceof ApiError ? e.message : String(e)));
    load();
    const id = setInterval(load, 5000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [name]);

  const node = cluster?.nodes[name];
  const configNode = draft?.nodes[name];
  const mine = useMemo(() => (instances ?? []).filter((i) => i.node === name), [instances, name]);
  const assigned = cluster ? Object.values(cluster.assignments).filter((a) => a.node === name).length : 0;
  const remaining = Math.max(mine.length, assigned);
  // A node the config declares but the live roster hasn't admitted yet has
  // nothing in `cluster.nodes`, so its facts fall back to the config entry and
  // the raft-only actions (drain, activate) stay hidden.
  const role = node?.role ?? configNode?.role ?? '';
  const unreachable = !!cluster?.unreachable.includes(name);
  const view = node ? nodeStatus(node, unreachable) : null;
  const usage = detail?.usage;
  const gpus = node?.gpus && (node.gpus.nvidia.length > 0 || node.gpus.nvidia_devices.length > 0 || node.gpus.render_nodes.length > 0) ? node.gpus : null;

  const setAvailability = async (to: 'active' | 'drain') => {
    if (to === 'drain') {
      const ok = await confirm({
        title: `Drain ${name}?`,
        body: 'Its containers move to other nodes and nothing new is placed here.',
        confirmLabel: `Drain ${name}`,
        confirmVariant: 'primary',
      });
      if (!ok) return;
    } else if (!(await confirm({ title: `Activate ${name}?`, body: 'New containers can be placed here again.', confirmLabel: `Activate ${name}`, confirmVariant: 'primary' }))) {
      return;
    }
    try {
      await api.setAvailability(name, to);
      toast(to === 'drain' ? `Draining ${name}.` : `${name} is active.`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not change availability.', { tone: 'danger' });
    }
  };

  /** Polls until the node is back (daemon: reachable with a newer start time, docker: reconnected), or gives up. */
  const watchRestart = async (kind: RestartKind, baseStartedAt: number) => {
    const began = Date.now();
    let sawDown = false;
    while (mounted.current && Date.now() - began < RESTART_TIMEOUT_MS[kind]) {
      await new Promise((r) => setTimeout(r, RESTART_POLL_MS));
      if (!mounted.current) return;
      let d: NodeDetailT;
      try {
        d = await api.getNode(name);
      } catch {
        // The node serving this page is the one restarting: the connection drops, keep asking.
        sawDown = true;
        continue;
      }
      if (!mounted.current) return;
      setDetail(d);
      const elapsed = Date.now() - began;
      let back: boolean;
      if (kind === 'docker') {
        if (d.usage.docker_connected === false) sawDown = true;
        back = d.usage.docker_connected === true && (sawDown || elapsed >= RESTART_SETTLE_MS);
      } else {
        if (!d.reachable) sawDown = true;
        const startedAt = clusterRef.current?.nodes[name]?.started_at ?? 0;
        const restarted = baseStartedAt > 0 ? startedAt > baseStartedAt : elapsed >= RESTART_SETTLE_MS;
        back = d.reachable && (sawDown || restarted);
      }
      if (back) {
        setRestarting(null);
        toast(kind === 'daemon' ? `${name} is back.` : `Docker on ${name} is back.`);
        return;
      }
    }
    if (!mounted.current) return;
    setRestarting(null);
    toast(
      kind === 'daemon'
        ? `${name} did not come back in time. Check its service logs.`
        : `Docker on ${name} did not reconnect in time. Check \`systemctl status docker\` on the node.`,
      { tone: 'danger' },
    );
  };

  const restart = async (kind: RestartKind) => {
    const breaksQuorum = kind === 'daemon' && !!detail?.restart_breaks_quorum;
    const ok = await confirm(
      kind === 'daemon'
        ? {
            title: `Restart clouduler on ${name}?`,
            body: (
              <>
                {breaksQuorum && (
                  <Banner tone="danger" title="The cluster loses quorum during this restart">
                    Too few other managers are reachable to keep a majority while {name} is down. Nothing can be scheduled or changed
                    until it is back, and if it does not come back the cluster stays stuck. Containers already running keep running.
                  </Banner>
                )}
                <p>The daemon stops and the service manager starts it again, usually within a few seconds. Running containers are not touched.</p>
              </>
            ),
            confirmLabel: breaksQuorum ? `Restart ${name} anyway` : `Restart clouduler on ${name}`,
            confirmVariant: breaksQuorum ? 'danger' : 'primary',
          }
        : {
            title: `Restart docker on ${name}?`,
            body: 'Every container on this node stops and starts again with the engine. They stay on this node, and the restart does not count as a crash loop.',
            confirmLabel: `Restart docker on ${name}`,
            confirmVariant: 'danger',
          },
    );
    if (!ok) return;
    const base = clusterRef.current?.nodes[name]?.started_at ?? 0;
    try {
      await (kind === 'daemon' ? api.restartNode(name) : api.restartNodeDocker(name));
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not restart.', { tone: 'danger' });
      return;
    }
    setRestarting(kind);
    void watchRestart(kind, base);
  };

  const retire = async () => {
    const ok = await confirm({
      title: `Remove ${name}?`,
      body: 'This takes the node out of the cluster for good. To use the machine again, run init on it.',
      confirmLabel: `Remove ${name}`,
      confirmVariant: 'danger',
      requireText: name,
    });
    if (!ok) return;
    try {
      await api.removeNode(name);
      navigate('/nodes');
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not remove the node.', { tone: 'danger' });
    }
  };

  if (!node && !configNode) {
    if (!cluster || !draft) return <p className="cl-muted">Loading node…</p>;
    return <Banner tone="warn" title={`No node named ${name}`}>Check the name on the Nodes page.</Banner>;
  }

  const diskOver = usage?.drives?.find((d) => d.total_bytes > 0 && 1 - d.free_bytes / d.total_bytes > 0.9);
  const cpu = usage ? cpuPercent(usage) : null;
  const mem = usage ? memPercent(usage) : null;

  return (
    <>
      <PageHeader
        breadcrumb={[{ label: 'Nodes', to: '/nodes' }, { label: name }]}
        title={name}
        sub={<code>{node?.rpc_addr ?? 'not yet reachable'}</code>}
        actions={
          isAdmin && node && (
            <>
              <Button icon="restart" loading={restarting === 'docker'} disabled={restarting !== null} onClick={() => void restart('docker')}>
                Restart docker
              </Button>
              <Button icon="restart" loading={restarting === 'daemon'} disabled={restarting !== null} onClick={() => void restart('daemon')}>
                Restart clouduler
              </Button>
              {node.availability === 'active' ? (
                <Button icon="pause" onClick={() => void setAvailability('drain')}>Drain {name}</Button>
              ) : (
                <Button variant="primary" icon="play" onClick={() => void setAvailability('active')}>Activate {name}</Button>
              )}
            </>
          )
        }
      />
      <div className="row" style={{ marginBottom: 'var(--space-3)' }}>
        {view ? <StatusBadge status={view.status} label={view.label} /> : <Tag>pending</Tag>}
        <Tag>{role}</Tag>
        {Object.entries(node?.labels ?? {}).map(([k, v]) => <Tag key={k}>{k}={v}</Tag>)}
      </div>

      <div className="stack">
        {restarting && (
          <Banner tone="info" title={restarting === 'daemon' ? `Restarting clouduler on ${name}` : `Restarting docker on ${name}`}>
            {restarting === 'daemon'
              ? 'Waiting for the node to come back. This page keeps polling, even if the node serving it is the one restarting.'
              : 'Waiting for docker to answer again. Containers on this node restart with it.'}
          </Banner>
        )}
        {error && !restarting && <Banner tone="warn">{error}</Banner>}
        {diskOver && (
          <Banner tone="danger" title="Disk almost full">
            {diskOver.drive} has {formatBytes(diskOver.free_bytes)} left. Free some space or move volumes elsewhere.
          </Banner>
        )}

        <div className="grid grid--2">
          <Panel title="Resources">
            {usage?.local || usage?.cpu_percent != null ? (
              <>
                {cpu != null && <Meter label="CPU" value={cpu} />}
                {mem != null && usage && (
                  <Meter label={`Memory ${formatBytes(usage.memory_used_bytes)} / ${formatBytes(usage.memory_total_bytes)}`} value={mem} />
                )}
                {usage?.drives?.map((d) => (
                  <Meter key={d.drive} label={`Disk ${d.drive}`} value={d.total_bytes > 0 ? (1 - d.free_bytes / d.total_bytes) * 100 : 0} />
                ))}
                <KV items={[
                  ['Load (1m)', usage ? `${usage.load_1m.toFixed(2)} on ${usage.cpu_count} cores` : '-'],
                  ['Uptime', usage?.uptime_seconds ? formatUptime(usage.uptime_seconds) : '-'],
                  ['Version', usage?.version ?? '-'],
                  ['Raft RPC', node?.rpc_addr ?? '-'],
                ]} />
              </>
            ) : (
              <p className="cl-sm cl-muted">Live numbers aren't available for this node yet.</p>
            )}
          </Panel>

          <Panel
            title="Networks and drives"
            actions={isAdmin && configNode && <Link to={`/settings/nodes/${encodeURIComponent(name)}`} className="cl-btn cl-btn--secondary cl-btn--sm"><Icon name="edit" size={16} /> Edit</Link>}
          >
            {!draft && <p className="cl-muted">Loading configuration…</p>}
            {draft && !configNode && <p className="cl-sm cl-muted">This node is not in the cluster config yet.</p>}
            {configNode && (
              <>
                <KV items={[
                  ['Role', configNode.role],
                  ['RPC port', configNode.rpc_port],
                  ['Data dir', configNode.data_dir ?? 'cluster default'],
                  ['Cluster key', configNode.generate_secret_key == null ? 'follows cluster setting' : configNode.generate_secret_key ? 'creates' : 'never creates'],
                  ['Scheduling', configNode.last_resort ? 'last resort' : 'normal'],
                ]} />
                {Object.entries(configNode.network).map(([net, addr]) => (
                  <div className="li" key={net}><strong>{net}</strong><code>{describeAddress(addr)}</code></div>
                ))}
                {Object.keys(configNode.network).length === 0 && <p className="cl-sm cl-muted">No networks configured.</p>}
                {Object.entries(configNode.drives).map(([drive, path]) => (
                  <div className="li" key={drive}><strong>{drive}</strong><code>{path}</code></div>
                ))}
                {Object.keys(configNode.drives).length === 0 && <p className="cl-sm cl-muted">No drives configured.</p>}
              </>
            )}
          </Panel>
        </div>

        {gpus && (
          <Panel title="GPUs">
            {gpus.nvidia.map((g) => (
              <div className="li" key={g.uuid}><strong>{g.index}: {g.name}</strong><code>{g.uuid}</code></div>
            ))}
            {gpus.nvidia.length === 0 && gpus.nvidia_devices.length > 0 && (
              <div className="li"><strong>NVIDIA</strong><code>{gpus.nvidia_devices.join(', ')}</code></div>
            )}
            {gpus.render_nodes.map((r) => (
              <div className="li" key={r.path}><strong>{r.driver || 'render node'}</strong><code>{r.path}</code></div>
            ))}
            {gpus.nvidia_devices.length > 0 && (
              <p className="cl-sm cl-muted">
                {gpus.nvidia_runtime
                  ? 'Docker has the nvidia runtime, so services can request these GPUs.'
                  : gpus.nvidia_hook
                    ? `Found ${gpus.nvidia_hook}, so services can request these GPUs.`
                    : 'Docker has no nvidia runtime and no NVIDIA container toolkit binary was found: install the toolkit before a service can request these GPUs.'}
              </p>
            )}
          </Panel>
        )}


        <Panel title={`Containers on ${name}`} flush>
          {mine.length === 0 && <p className="cl-sm cl-muted" style={{ padding: 'var(--space-4)' }}>Nothing is running here.</p>}
          {mine.map((i) => {
            const v = instanceStatus(i);
            return (
              <ContainerRow
                key={i.id}
                name={i.id}
                image={i.image ?? ''}
                status={v.status}
                onOpen={() => navigate(`/instances/${encodeURIComponent(i.id)}`)}
              />
            );
          })}
        </Panel>

        <DaemonLogs name={name} />

        {isAdmin && node && (
          <Panel title="Retire this node">
            <p className="cl-sm cl-muted">
              Removing a node takes it out of the cluster for good.
              {remaining > 0 ? ` ${name} still runs ${remaining} container${remaining === 1 ? '' : 's'}. Drain it first.` : ''}
            </p>
            <Button variant="danger" icon="x" disabled={remaining > 0} onClick={() => void retire()}>Remove {name}</Button>
          </Panel>
        )}
      </div>
    </>
  );
}

export function describeAddress(addr: NodeAddress): string {
  if (addr === null) return '(no address, access only)';
  if (typeof addr === 'string') return addr;
  const ports = addr.open_all ? 'all ports' : addr.open_ports.map((p) => `${p.port}/${p.protocol}`).join(', ');
  if ('ip' in addr) return ports ? `${addr.ip} (open: ${ports})` : addr.ip;
  if ('interface' in addr) return ports ? `${addr.interface} (open: ${ports})` : addr.interface;
  const parts = [addr.ipv4, addr.ipv6, addr.domain].filter((v): v is string => !!v);
  const base = parts.length > 0 ? parts.join(', ') : '(no address set)';
  return ports ? `${base} — open: ${ports}` : base;
}

function levelOf(l: NodeLogLine): LogViewLine['level'] {
  return l.level === 'trace' ? 'debug' : l.level;
}

function DaemonLogs({ name }: { name: string }) {
  const { isAdmin } = useAuth();
  const [open, setOpen] = useState(false);
  const { items, connected } = useEventSource<NodeLogLine>(nodeLogsUrl(name), {
    limit: 500,
    dedupeKey: (l) => String(l.seq),
    enabled: open && isAdmin,
    events: ['log'],
  });
  const lines: LogViewLine[] = items.map((l) => ({
    t: new Date(l.timestamp).toLocaleTimeString([], { hour12: false }),
    level: levelOf(l),
    msg: l.message,
  }));
  return (
    <Panel title="Daemon logs" actions={isAdmin && <Button size="sm" onClick={() => setOpen((v) => !v)}>{open ? 'Hide logs' : 'Show logs'}</Button>}>
      {!isAdmin && <p className="cl-sm cl-muted">Daemon logs are visible to admins.</p>}
      {open && (
        <>
          <p className="cl-sm cl-muted">{connected ? 'Streaming.' : 'Connecting…'}</p>
          <LogView lines={lines} label={`${name} daemon logs`} />
        </>
      )}
    </Panel>
  );
}
