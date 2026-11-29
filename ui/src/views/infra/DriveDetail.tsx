// /storage/drives/:name: one drive, its nodes, volumes and backup schedules.

import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { DriveNodeStatus, DriveOverride, DriveRecoverResult, VolumeState } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Banner, Button, KV, PageHeader, Panel, Tag, useConfirm, useToast } from '../../ds';
import { OVERRIDE_LABEL } from '../../lib/driveHealth';
import { relativeTime } from '../../lib/format';
import { useClusterState } from '../../state/store';
import { useDrives } from './Storage';
import { DataTable } from './table';
import { CompareCopies, StorageSection, VolumeBanners, VolumesTable } from './volumes';

const OVERRIDE_BODY: Record<DriveOverride, (drive: string, node: string) => string> = {
  force_healthy: (drive, node) =>
    `${drive} on ${node} is treated as healthy whatever the node's health probe says, so instances can be placed and synced there again. If the drive is really failing this risks data loss. Until you clear the override the probe cannot change this.`,
  force_paused: (drive, node) =>
    `Instances already running on ${drive} on ${node} keep running, but nothing new is placed there, instances with a volume on it are not started or restarted, and it stops receiving syncs. It stays a valid sync source. Until you clear the override the probe cannot change this.`,
  force_failed: (drive, node) =>
    `${drive} on ${node} is treated as dead: its copies are ignored and its instances move to the freshest healthy replica. Until you clear the override the probe cannot change this.`,
};

function healthTag(n: DriveNodeStatus) {
  const tone = n.state === 'healthy' ? 'ok' : n.state === 'paused' ? 'warn' : 'danger';
  return (
    <>
      <Tag tone={tone}>{n.state}</Tag>
      {n.source === 'operator' && <> <Tag tone="brand">operator override</Tag></>}
    </>
  );
}

export function DriveDetail() {
  const { name = '' } = useParams();
  const cluster = useClusterState();
  const { isAdmin } = useAuth();
  const { drives, error } = useDrives();
  const toast = useToast();
  const confirm = useConfirm();
  const [comparing, setComparing] = useState<VolumeState | null>(null);
  // Per node: a recovery in flight, and what the last one answered.
  const [recovering, setRecovering] = useState<Record<string, boolean>>({});
  const [recovered, setRecovered] = useState<Record<string, DriveRecoverResult>>({});
  const drive = drives?.find((d) => d.name === name);
  const volumes = cluster ? Object.values(cluster.volumes).filter((v) => v.id.startsWith(`${name}/`)) : [];
  const targets = cluster ? Object.values(cluster.restic_targets).filter((t) => t.drive === name) : [];

  const resolve = async (keep: string, other: string) => {
    const ok = await confirm({
      title: `Keep the copy on ${keep}?`,
      body: `The copy on ${other} is overwritten with the copy on ${keep}. Save anything you need from ${other} first.`,
      confirmLabel: `Keep ${keep}`,
      confirmVariant: 'danger',
    });
    if (!ok) return;
    try {
      await api.resolveDrive(name, keep);
      toast(`Keeping the copy on ${keep}.`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not resolve the conflict.', { tone: 'danger' });
    }
  };
  const setOverride = async (node: string, mode: DriveOverride | null) => {
    const label = mode ? OVERRIDE_LABEL[mode] : 'Clear override';
    const ok = await confirm({
      title: mode ? `${label} for ${name} on ${node}?` : `Clear the override on ${name} on ${node}?`,
      body: mode
        ? OVERRIDE_BODY[mode](name, node)
        : `The node's own health probe decides again whether ${name} on ${node} is healthy, paused or failed.`,
      confirmLabel: label,
      confirmVariant: mode === 'force_healthy' ? 'primary' : 'danger',
    });
    if (!ok) return;
    try {
      if (mode) await api.setDriveOverride(name, node, mode);
      else await api.clearDriveOverride(name, node);
      toast(mode ? `${label}: ${name} on ${node}.` : `Override cleared on ${node}.`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not change the drive override.', { tone: 'danger' });
    }
  };
  const recover = async (node: string) => {
    const ok = await confirm({
      title: `Recover ${name} on ${node}?`,
      body: `${node} re-learns where ${name} is mounted, verifies the drive with fresh health probes and, only if they pass, marks it healthy and clears any operator override. It then rejoins as a plain replica: only the volumes that changed elsewhere while it was out are resynced, and its copy is not used as a source for the ones it is behind on. If verification fails nothing changes and the reason is shown.`,
      confirmLabel: 'Recover',
    });
    if (!ok) return;
    setRecovering((r) => ({ ...r, [node]: true }));
    setRecovered(({ [node]: _gone, ...rest }) => rest);
    try {
      const result = await api.recoverDrive(name, node);
      setRecovered((r) => ({ ...r, [node]: result }));
      toast(
        result.recovered ? `${name} on ${node} is healthy again.` : `${name} on ${node} was not recovered: ${result.reason ?? 'verification failed'}`,
        result.recovered ? undefined : { tone: 'danger' },
      );
    } catch (e) {
      const reason = e instanceof ApiError ? e.message : 'Could not reach the node to recover the drive.';
      setRecovered((r) => ({ ...r, [node]: { recovered: false, reason, state: 'failed' } }));
      toast(reason, { tone: 'danger' });
    } finally {
      setRecovering((r) => ({ ...r, [node]: false }));
    }
  };
  const failBack = async () => {
    try {
      await api.failbackDrive(name);
      toast(`Handing ${name} back.`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not fail back.', { tone: 'danger' });
    }
  };

  if (error) return <Banner tone="danger">{error}</Banner>;
  if (!drive) return <p className="sub">{drives ? `No drive named ${name}.` : 'Loading drive…'}</p>;

  return (
    <>
      <PageHeader
        breadcrumb={[{ label: 'Storage', to: '/storage' }, { label: name }]}
        title={name}
        sub={`${drive.mode} · sync every ${drive.sync_interval}`}
        actions={isAdmin && <Link to="/storage/backups"><Button icon="archive">Restore from backup</Button></Link>}
      />
      <div className="tabpad stack">
        {drive.served?.conflict && (
          <Banner tone="danger" title={`${name} has diverged copies`}>
            The copies on {drive.served.conflict.holder} and {drive.served.conflict.other} were both changed while they were apart.
            Nothing is synced between them and {drive.served.conflict.holder} keeps serving. Keep one copy: the other is overwritten,
            so save anything you need from it first. {drive.served.conflict.reason}
            {isAdmin && (
              <span className="acts">
                {[drive.served.conflict.holder, drive.served.conflict.other].map((keep, i, both) => (
                  <Button key={keep} size="sm" onClick={() => void resolve(keep, both[1 - i])}>Keep {keep}</Button>
                ))}
              </span>
            )}
          </Banner>
        )}
        {drive.nodes.filter((n) => n.fs_warnings.length > 0).map((n) => (
          <Banner key={n.node} tone="warn" title={`${name} spans more than one filesystem on ${n.node}`}>
            <ul>
              {n.fs_warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </Banner>
        ))}
        {drive.served?.failback_blocked && (
          <Banner tone="warn" title={`${name} could not fail back`}>{drive.served.failback_blocked}</Banner>
        )}
        {isAdmin && drive.mode === 'served' && drive.served && drive.served.holder !== drive.served_by[0]
          && !drive.served.conflict && !drive.served.handover_to && (
          <div><Button onClick={() => void failBack()}>Fail back now</Button></div>
        )}
        {drive.nodes
          .filter((n) => n.state !== 'healthy')
          .map((n) => (
            <Banner
              key={n.node}
              tone={n.state === 'failed' ? 'danger' : 'warn'}
              title={`${name} is ${n.state} on ${n.node}`}
            >
              {n.state === 'paused'
                ? 'Instances already running on it keep running, but nothing new is placed there, instances with a volume on it are not started or restarted, and it receives no syncs until it recovers.'
                : 'Its copies are ignored and its instances move to the freshest healthy replica.'}
              {n.reason && <> {n.reason}.</>}
              {n.source === 'operator' && ' An operator override is in force, so the node\'s own health probe is ignored until it is cleared.'}
              {n.escalates_at != null && (
                <> If it has not recovered by then it is marked failed automatically: {relativeTime(n.escalates_at)}.</>
              )}
              {recovered[n.node] && !recovered[n.node].recovered && (
                <> Recovery was refused: {recovered[n.node].reason}</>
              )}
              {n.held.length > 0 && (
                <ul>
                  {n.held.map((h) => (
                    <li key={h.instance}>
                      <Link to={`/instances/${h.instance}`}>{h.instance}</Link>: {h.reason}
                    </li>
                  ))}
                </ul>
              )}
            </Banner>
          ))}
        <VolumeBanners volumes={volumes} onCompare={setComparing} />

        <div className="grid grid--2">
          <Panel title="Nodes" flush>
            <DataTable
              caption="Implementing nodes"
              rows={drive.nodes.map((n) => ({ ...n, id: n.node }))}
              empty="No node implements this drive."
              columns={[
                { key: 'node', header: 'Node', render: (n) => <strong>{n.node}</strong> },
                { key: 'reach', header: 'Reachable', render: (n) => <Tag tone={n.reachable ? 'ok' : 'danger'}>{n.reachable ? 'yes' : 'no'}</Tag> },
                {
                  key: 'fs',
                  header: 'Layout',
                  render: (n) =>
                    n.fs_warnings.length > 0 ? (
                      <span title={n.fs_warnings.join('\n')}>
                        <Tag tone="warn">layout</Tag>
                      </span>
                    ) : (
                      '-'
                    ),
                },
                { key: 'health', header: 'Health', render: (n) => healthTag(n) },
                { key: 'why', header: 'Reason', render: (n) => (n.reason ? <span title={n.reason}>{n.reason}</span> : '-') },
                { key: 'since', header: 'Since', render: (n) => (n.since ? relativeTime(n.since) : '-') },
                ...(isAdmin
                  ? [{
                      key: 'recover',
                      header: 'Recover',
                      render: (n: DriveNodeStatus) =>
                        n.state === 'healthy' && n.watcher_state === 'healthy' ? (
                          '-'
                        ) : (
                          <span className="acts">
                            <Button size="sm" loading={recovering[n.node]} disabled={!n.reachable} onClick={() => void recover(n.node)}>
                              {recovering[n.node] ? 'Verifying…' : 'Recover'}
                            </Button>
                            {recovered[n.node] && (
                              <Tag tone={recovered[n.node].recovered ? 'ok' : 'danger'}>
                                {recovered[n.node].recovered ? 'recovered' : 'refused'}
                              </Tag>
                            )}
                          </span>
                        ),
                    }]
                  : []),
                ...(isAdmin
                  ? [{
                      key: 'override',
                      header: 'Override',
                      render: (n: DriveNodeStatus) => (
                        <span className="acts">
                          {(['force_healthy', 'force_paused', 'force_failed'] as DriveOverride[])
                            .filter((mode) => mode !== n.override_mode)
                            .map((mode) => (
                              <Button key={mode} size="sm" onClick={() => void setOverride(n.node, mode)}>
                                {OVERRIDE_LABEL[mode]}
                              </Button>
                            ))}
                          {n.override_mode && (
                            <Button size="sm" onClick={() => void setOverride(n.node, null)}>Clear override</Button>
                          )}
                        </span>
                      ),
                    }]
                  : []),
                ...(drive.mode === 'served' ? [{ key: 'prio', header: 'Priority', render: (n: { node: string }) => drive.served_by.indexOf(n.node) + 1 || '-' }] : []),
              ]}
            />
          </Panel>
          <Panel title="About">
            <KV items={[
              ['Mode', drive.mode],
              ['Sync interval', drive.sync_interval],
              ...(drive.mode === 'served' ? [['Active server', drive.active_server ?? 'none reachable'] as [string, string]] : []),
              ...(drive.mode === 'served' ? [['Fail back', drive.failback] as [string, string]] : []),
              ...(drive.served ? [['Holder', drive.served.holder], ['Handover', drive.served.handover_to ?? '-']] as [string, string][] : []),
              ['Volumes', volumes.length],
            ]} />
          </Panel>
        </div>

        <StorageSection id="dvol-h" title="Volumes">
          <Panel flush>
            <VolumesTable volumes={volumes} onCompare={setComparing} showDrive={false} />
          </Panel>
        </StorageSection>

        <CompareCopies volume={comparing} onClose={() => setComparing(null)} />

        <StorageSection id="dbk-h" title="Backups">
          <Panel flush>
            <DataTable
              caption="Backup schedules for this drive"
              rows={targets.map((t) => ({ ...t, id: t.id }))}
              empty={<>No backup schedules for this drive. Add one on the <Link to="/storage/backups">Backups tab</Link>.</>}
              columns={[
                { key: 'dest', header: 'Destination', render: (t) => cluster?.restic_destinations[t.destination_id]?.name ?? t.destination_id },
                { key: 'freq', header: 'Frequency', render: (t) => `every ${Math.round(t.frequency_secs / 3600)}h` },
                { key: 'last', header: 'Last run', render: (t) => (t.last_run ? relativeTime(t.last_run) : 'never') },
                { key: 'en', header: 'State', render: (t) => <Tag tone={t.enabled ? 'ok' : undefined}>{t.enabled ? 'enabled' : 'paused'}</Tag> },
              ]}
            />
          </Panel>
        </StorageSection>
      </div>
    </>
  );
}
