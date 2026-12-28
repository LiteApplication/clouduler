// /storage/drives/:name/<volume>: one volume, its copies, who mounts it and what needs doing.

import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import { Banner, Button, KV, PageHeader, Panel, useConfirm, useToast } from '../../ds';
import { useClusterState } from '../../state/store';
import { CompareCopies, StorageSection, VolumeBanners, VolumesTable } from './volumes';

/** The deployed stacks mounting `id`; null while they are being read. */
function useStacksMounting(id: string, names: string[]): string[] | null {
  const [stacks, setStacks] = useState<string[] | null>(null);
  const key = names.join('\n');
  useEffect(() => {
    let off = false;
    Promise.all((key ? key.split('\n') : []).map((n) => api.getStack(n).catch(() => null))).then((all) => {
      if (!off) setStacks(all.flatMap((s) => (s?.requirements?.volumes?.includes(id) ? [s.name] : [])));
    });
    return () => {
      off = true;
    };
  }, [id, key]);
  return stacks;
}

export function VolumeDetail() {
  const { name: drive = '', '*': volumeName = '' } = useParams();
  const id = `${drive}/${volumeName}`;
  const cluster = useClusterState();
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const confirm = useConfirm();
  const copiesRef = useRef<HTMLDivElement>(null);
  const [creating, setCreating] = useState(false);
  const volume = cluster?.volumes[id];
  const stacks = useStacksMounting(id, Object.keys(cluster?.stacks ?? {}).sort());
  // The copies are read from disk, so only read them again when the volume moved.
  const copiesKey = volume && JSON.stringify([volume.id, volume.generation, volume.primary, volume.replicas]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const copies = useMemo(() => volume ?? null, [copiesKey]);
  const showCopies = () => copiesRef.current?.scrollIntoView?.({ block: 'nearest' });

  const createPlaceholder = async () => {
    const ok = await confirm({
      title: `Create .clouduler-placeholder in ${id}?`,
      body: 'An empty file is written at the root of the source copy, so the volume no longer reads as empty. It does not count as data: a sync that would wipe a populated copy is still refused. A database that needs an empty directory to initialise will refuse to start with it.',
      confirmLabel: 'Create placeholder',
      confirmVariant: 'primary',
    });
    if (!ok) return;
    setCreating(true);
    try {
      const { node } = await api.createVolumePlaceholder(drive, volumeName);
      toast(`Created .clouduler-placeholder in ${id} on ${node}.`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : 'Could not create the placeholder.', { tone: 'danger' });
    } finally {
      setCreating(false);
    }
  };

  const header = (
    <PageHeader
      breadcrumb={[{ label: 'Storage', to: '/storage' }, { label: drive, to: `/storage/drives/${encodeURIComponent(drive)}` }, { label: volumeName }]}
      title={id}
      sub={volume && `primary on ${volume.primary} · generation ${volume.generation}`}
      actions={isAdmin && volume && <Button icon="plus" loading={creating} onClick={() => void createPlaceholder()}>Create placeholder file</Button>}
    />
  );

  if (!volume) {
    return (
      <>
        {header}
        <p className="sub tabpad">{cluster ? `No volume named ${id}.` : 'Loading volume…'}</p>
      </>
    );
  }

  return (
    <>
      {header}
      <div className="tabpad stack">
        <VolumeBanners volumes={[volume]} onCompare={showCopies} />
        {volume.looks_empty && !volume.sync_refused && (
          <Banner tone="info" title="What to do with an empty volume">
            If it is meant to be empty for now, create the placeholder file. If data is missing, compare the copies below and
            restore from a backup. If nothing needs it any more, remove it from its stack and delete it everywhere.
          </Banner>
        )}
        <StorageSection id="vol-h" title="State">
          <Panel flush>
            <VolumesTable volumes={[volume]} onCompare={showCopies} showDrive={false} />
          </Panel>
        </StorageSection>
        <Panel title="Used by">
          <KV items={[
            ['Stacks', stacks === null ? 'Checking…' : stacks.length === 0 ? 'No deployed stack mounts it.' : (
              <span className="row">{stacks.map((s) => <Link key={s} to={`/stacks/${encodeURIComponent(s)}`}>{s}</Link>)}</span>
            )],
            ['Backups', <Link to="/storage/backups">Restore or schedule</Link>],
          ]} />
        </Panel>
        <div ref={copiesRef}>
          <CompareCopies volume={copies} onDeleted={() => navigate(`/storage/drives/${encodeURIComponent(drive)}`)} />
        </div>
      </div>
    </>
  );
}
