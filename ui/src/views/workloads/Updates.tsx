import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { BulkResult, InstanceState, InstanceUpdate, RegistryAccount, UpdateRow } from '../../api/types';
import { Banner, Button, Chip, DataTable, EmptyState, Icon, PageHeader, Panel, StatusBadge, Tag, TextField, type Column } from '../../ds';
import { relativeTime, shortDigest, shortImage } from '../../lib/format';
import { UPDATE_STEPS, isUpdateActive } from '../../lib/updates';
import { useClusterState } from '../../state/store';
import { SelfUpdatePanel } from '../infra/SettingsUpdate';
import { RegistryAccounts } from './RegistryAccounts';
import './workloads.css';

type Status = 'update' | 'drift' | 'current' | 'unknown';
type UpdateStep = (typeof UPDATE_STEPS)[number];

/** Unix milliseconds of the newest registry check any row reports, or null. */
export function latestCheck(list: UpdateRow[]): number | null {
  const secs = list.reduce((max, r) => Math.max(max, r.checked_at ?? 0), 0);
  return secs > 0 ? secs * 1000 : null;
}

const REFRESH_POLL_MS = 3000;
const REFRESH_WAIT_MS = 2 * 60 * 1000;

/** "24h", "90m", "45s" for an auto-update delay. */
function delayLabel(secs: number): string {
  if (secs >= 3600 && secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs >= 60 && secs % 60 === 0) return `${secs / 60}m`;
  return `${secs}s`;
}

/** What `x-clouduler.auto_update` is doing about this row, if it is on. */
function AutoUpdateNote({ row, now }: { row: UpdateRow; now: number }) {
  const auto = row.auto_update;
  if (!auto) return null;
  const mode = auto.mode === 'notify' ? 'Auto-update: notify' : 'Auto-update';
  let detail: string | null = null;
  let danger = false;
  switch (auto.outcome) {
    case 'waiting':
      detail = auto.apply_at && auto.apply_at * 1000 > now ? `auto-applies ${relativeTime(auto.apply_at, now)}` : 'auto-applies shortly';
      break;
    case 'queued':
      detail = 'auto-applying';
      break;
    case 'updated':
      detail = 'auto-applied';
      break;
    case 'failed':
      detail = 'failed, not retried for this image';
      danger = true;
      break;
    case 'notified':
      detail = 'notified';
      break;
    default:
      detail = row.update_available ? 'picked up at the next check' : null;
  }
  const delay = auto.mode === 'apply' && auto.delay_secs > 0 ? ` (delay ${delayLabel(auto.delay_secs)})` : '';
  return (
    <span className={`sub${danger ? ' wl-danger' : ''}`} title={auto.error ?? undefined}>
      {mode}
      {delay}
      {detail ? `: ${detail}` : ''}
      {danger && auto.error ? ` (${auto.error})` : ''}
    </span>
  );
}

/** One row's verdict, in the order that matters: an error means we do not
 *  know, and "we do not know" must never render as "up to date". */
function statusOf(row: UpdateRow): Status {
  if (row.error || !row.latest_digest) return 'unknown';
  // Not running but pinned: the server flags it when the pin is behind.
  if (row.update_available) return 'update';
  if (!row.running_digest) return 'unknown';
  if (row.pin_drift) return 'drift';
  return 'current';
}

/** Rows needing action float to the top. */
const STATUS_PRIORITY: Record<Status, number> = { update: 0, drift: 1, unknown: 2, current: 3 };

const FILTERS: { status: Status; label: string }[] = [
  { status: 'update', label: 'Behind' },
  { status: 'drift', label: 'Off pin' },
  { status: 'unknown', label: 'Unknown' },
  { status: 'current', label: 'Up to date' },
];

/** How long after its new container started a row keeps watching its healthcheck. */
const HEALTH_WATCH_SECS = 180;
/** A finished update stays on its row for a day, then goes quiet. */
const RECENT_RESULT_SECS = 24 * 60 * 60;

/** Where dismissed failures are remembered: id -> the `at` of the failure that
 *  was dismissed. Failed records persist in replicated state, so without this
 *  the banner would never go away; matching on `at` means a newer failure of
 *  the same instance shows up again. */
const DISMISSED_KEY = 'clouduler.updates.dismissedFailures';

/** Looks like a registry login problem, as opposed to an outage or a typo. */
const AUTH_ERROR = /401|403|unauthori[sz]ed|denied|auth/i;

function loadDismissed(): Record<string, number> {
  try {
    const raw = localStorage.getItem(DISMISSED_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, number>) : {};
  } catch {
    return {};
  }
}

function saveDismissed(map: Record<string, number>) {
  try {
    localStorage.setItem(DISMISSED_KEY, JSON.stringify(map));
  } catch {
    // Storage blocked (private window, quota): the dismissal just lasts until reload.
  }
}

const STEP_LABEL: Record<'queued' | UpdateStep, string> = {
  queued: 'Queued',
  pulling: 'Downloading',
  stopping: 'Stopping the old one',
  starting: 'Starting the new one',
  started: 'Started',
};

/** A digest that copies itself on click: the short form is for eyeballing, the
 *  full value is what you paste into a registry or a pin. */
function Digest({ digest, tone }: { digest: string; tone?: 'brand' | 'warn' | 'danger' }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = () => {
    try {
      void navigator.clipboard?.writeText(digest)?.catch(() => {});
    } catch {
      // No clipboard (insecure context): nothing to copy to.
    }
    setCopied(true);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1200);
  };
  return (
    <button type="button" className={`wl-digest${tone ? ` wl-digest--${tone}` : ''}`} title={`Copy ${digest}`} onClick={copy}>
      {copied ? 'Copied' : shortDigest(digest)}
    </button>
  );
}

function VersionCell({ row, status }: { row: UpdateRow; status: Status }) {
  if (!row.running_digest) {
    if (status === 'update' && row.pinned_digest && row.latest_digest) {
      return (
        <span className="wl-inline">
          <Icon name="lock" size={14} />
          <Digest digest={row.pinned_digest} />
          <span className="muted" aria-label="to">→</span>
          <Digest digest={row.latest_digest} tone="brand" />
        </span>
      );
    }
    return <span>-</span>;
  }
  return (
    <span className="wl-inline">
      {status === 'update' && row.latest_digest ? (
        <>
          <Digest digest={row.running_digest} />
          <span className="muted" aria-label="to">→</span>
          <Digest digest={row.latest_digest} tone="brand" />
        </>
      ) : status === 'drift' && row.pinned_digest ? (
        <>
          <Digest digest={row.running_digest} />
          <span className="muted" aria-label="should be">→</span>
          <Icon name="lock" size={14} />
          <Digest digest={row.pinned_digest} tone="danger" />
        </>
      ) : (
        <>
          <Digest digest={row.running_digest} />
          {row.pinned_digest && <Icon name="lock" size={14} label={`Pinned to ${row.pinned_digest}`} />}
        </>
      )}
    </span>
  );
}

/** The progress phase to draw for a row: its record's step while that is live,
 *  `started` while only the healthcheck is left, and `queued` otherwise. */
function stepOf(update: InstanceUpdate | undefined, waitingForHealth: boolean): 'queued' | UpdateStep {
  if (update && (update.phase === 'pulling' || update.phase === 'stopping' || update.phase === 'starting')) return update.phase;
  return waitingForHealth ? 'started' : 'queued';
}

export function Updates() {
  const [rows, setRows] = useState<UpdateRow[] | null>(null);
  const [accounts, setAccounts] = useState<RegistryAccount[]>([]);
  const [accountsOpen, setAccountsOpen] = useState(false);
  /** Only the in-progress HTTP request: a row id, 'bulk' or 'pin'. */
  const [busy, setBusy] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const checkedAtRef = useRef<number | null>(null);
  checkedAtRef.current = checkedAt;
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<BulkResult[] | null>(null);
  const cluster = useClusterState();
  const updates = useMemo(() => cluster?.instance_updates ?? {}, [cluster]);
  /** Instances an `apply` accepted whose new record has not reached this
   *  browser yet, so a row never flickers back to its button in between. The
   *  value is the `started_at` of the record that existed when the request was
   *  sent (0 for none). */
  const [requested, setRequested] = useState<Record<string, number>>({});
  /** Recently started instances' latest `/api/instances` poll, for the
   *  healthcheck that follows the last update step. */
  const [live, setLive] = useState<Record<string, InstanceState>>({});
  const [now, setNow] = useState(() => Date.now());
  const [dismissed, setDismissed] = useState<Record<string, number>>(loadDismissed);
  const [statusFilter, setStatusFilter] = useState<Status | null>(null);
  const [query, setQuery] = useState('');
  /** Every id accepted since nothing was last in flight, for "Updating 3 of 8". */
  const [batch, setBatch] = useState<Set<string>>(new Set());
  /** Each batch member's furthest progress (0 to 1), so the overall bar only moves forward. */
  const bestShare = useRef(new Map<string, number>());

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 15000);
    return () => clearInterval(id);
  }, []);

  // Everything below is derived from the replicated record, so an update
  // started from another browser, the cli, or before this page was opened
  // shows up here all the same.
  const active = useMemo(() => Object.keys(updates).filter((id) => isUpdateActive(updates[id])), [updates]);
  const inFlight = useMemo(() => new Set([...active, ...Object.keys(requested)]), [active, requested]);
  const nowSecs = Math.floor(now / 1000);
  const healthWatch = useMemo(
    () =>
      Object.keys(updates).filter((id) => {
        const u = updates[id];
        return u.phase === 'started' && nowSecs - u.at < HEALTH_WATCH_SECS && live[id]?.health !== 'healthy';
      }),
    [updates, live, nowSecs],
  );
  const failedUpdates = useMemo(
    () => Object.entries(updates).filter(([id, u]) => u.phase === 'failed' && dismissed[id] !== u.at),
    [updates, dismissed],
  );

  const load = useCallback(async () => {
    setChecking(true);
    try {
      const list = await api.listUpdates();
      setRows(list);
      setCheckedAt(latestCheck(list));
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setChecking(false);
    }
  }, []);

  /** Ask the leader to check the registries now, then poll the (cached) list
   *  until the check time moves. The check runs on the leader in the
   *  background and can take longer than a request may, and a Refresh pressed
   *  just after another is answered with the cached result, so the wait is
   *  capped. */
  const refresh = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    try {
      const before = checkedAtRef.current ?? 0;
      const { started } = await api.refreshUpdates();
      if (started) {
        const deadline = Date.now() + REFRESH_WAIT_MS;
        while (Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, REFRESH_POLL_MS));
          const list = await api.listUpdates();
          if ((latestCheck(list) ?? 0) > before) break;
        }
      }
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setRefreshing(false);
    }
  }, [load]);

  const loadAccounts = useCallback(async () => {
    try {
      setAccounts(await api.listRegistries());
    } catch {
      // A node with no cluster key cannot open the logins. That is worth saying
      // inside the accounts sheet, not as a page-level error.
      setAccounts([]);
    }
  }, []);

  // Loading only reads what the leader last found out: the registries are
  // asked on the cluster's timer and by Refresh, never by opening this page.
  useEffect(() => {
    void load();
    void loadAccounts();
  }, [load, loadAccounts]);

  // A requested instance stops being "requested" once its new record is here.
  // The timeout covers one the server skipped (already mid-update, or gone).
  useEffect(() => {
    setRequested((prev) => {
      const ids = Object.keys(prev);
      const keep = ids.filter((id) => {
        const u = updates[id];
        return !u || ((u.phase === 'started' || u.phase === 'failed') && u.started_at === prev[id]);
      });
      if (keep.length === ids.length) return prev;
      return Object.fromEntries(keep.map((id) => [id, prev[id]]));
    });
  }, [updates]);
  useEffect(() => {
    if (Object.keys(requested).length === 0) return;
    const id = setTimeout(() => setRequested({}), 15000);
    return () => clearTimeout(id);
  }, [requested]);

  // The batch grows while work is in flight and resets once the queue drains.
  useEffect(() => {
    setBatch((prev) => {
      if (inFlight.size === 0) return prev.size === 0 ? prev : new Set();
      if ([...inFlight].every((id) => prev.has(id))) return prev;
      return new Set([...prev, ...inFlight]);
    });
  }, [inFlight]);

  // Re-check digests whenever an update record settles (started or failed), so
  // the rows catch up on their own. Keyed on the records rather than on
  // "something was in flight": a fast update can go from queued to started
  // between two renders and would otherwise never trigger a reload, leaving the
  // row on its stale "behind" button.
  const settledKey = useMemo(
    () =>
      Object.entries(updates)
        .filter(([, u]) => u.phase === 'started' || u.phase === 'failed')
        .map(([id, u]) => `${id}:${u.phase}:${u.at}`)
        .sort()
        .join(','),
    [updates],
  );
  const lastSettled = useRef<string | null>(null);
  useEffect(() => {
    const prev = lastSettled.current;
    lastSettled.current = settledKey;
    if (prev !== null && prev !== settledKey) void load();
  }, [settledKey, load]);

  // The replicated record ends at "started"; whether a healthcheck still has to
  // pass is a live docker question. Polled only while some freshly started
  // instance has not reported healthy.
  const healthKey = healthWatch.join(',');
  useEffect(() => {
    if (!healthKey) return;
    const watched = healthKey.split(',');
    let cancelled = false;
    const tick = async () => {
      try {
        const instances = await api.listInstances();
        if (cancelled) return;
        setLive((prev) => {
          const next = { ...prev };
          for (const i of instances) if (watched.includes(i.id)) next[i.id] = i;
          return next;
        });
      } catch {
        // A failed poll is not worth surfacing; the next tick retries.
      }
    };
    void tick();
    const id = setInterval(() => void tick(), 3000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [healthKey]);

  // A pin result that fully succeeded has nothing left to say.
  useEffect(() => {
    if (!results || results.some((r) => !r.ok)) return;
    const id = setTimeout(() => setResults(null), 8000);
    return () => clearTimeout(id);
  }, [results]);

  const counts = useMemo(() => {
    const c: Record<Status, number> = { update: 0, drift: 0, unknown: 0, current: 0 };
    for (const r of rows ?? []) c[statusOf(r)] += 1;
    return c;
  }, [rows]);
  const unpinned = useMemo(() => (rows ?? []).filter((r) => !r.pinned_digest && r.running_digest), [rows]);
  const sortedRows = useMemo(
    () =>
      [...(rows ?? [])].sort((a, b) => {
        const priority = STATUS_PRIORITY[statusOf(a)] - STATUS_PRIORITY[statusOf(b)];
        return priority !== 0 ? priority : a.id.localeCompare(b.id);
      }),
    [rows],
  );
  const visibleRows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return sortedRows.filter((r) => {
      if (statusFilter && statusOf(r) !== statusFilter) return false;
      if (!q) return true;
      return [r.id, r.image, r.node, r.stack, r.service].some((f) => f?.toLowerCase().includes(q));
    });
  }, [sortedRows, statusFilter, query]);

  /** Whether this row's update is running (or just requested, or its new
   *  container is still passing its healthcheck). */
  const rowInFlight = useCallback(
    (id: string) => inFlight.has(id) || (updates[id]?.phase === 'started' && live[id]?.health === 'starting'),
    [inFlight, updates, live],
  );
  const behindIdle = useMemo(() => (rows ?? []).filter((r) => statusOf(r) === 'update' && !inFlight.has(r.id)), [rows, inFlight]);
  async function runPin() {
    setBusy('pin');
    setError(null);
    setResults(null);
    try {
      setResults(await api.pinUpdates());
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  /** Move a pin the container is not on to the digest it runs: no pull, no restart. */
  async function repin(id: string) {
    setBusy(id);
    setError(null);
    setResults(null);
    try {
      setResults(await api.repinUpdates([id]));
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  /** Start updates. The server answers once every instance is queued in the
   *  replicated update record and rolls through them from there (one download
   *  and one restart at a time per node). The ids are always sent explicitly:
   *  an empty list means "everything" server-side, and this view already has
   *  the answer. Instances already mid-update are skipped by the server, which
   *  is why queueing more while others run is safe. */
  async function startUpdate(ids: string[]) {
    if (ids.length === 0) return;
    setBusy(ids.length === 1 ? ids[0] : 'bulk');
    setError(null);
    setResults(null);
    try {
      const { accepted } = await api.applyUpdates(ids);
      setRequested((prev) => ({ ...prev, ...Object.fromEntries(accepted.map((id) => [id, updates[id]?.started_at ?? 0])) }));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  function dismissFailures() {
    const next = { ...dismissed };
    for (const [id, u] of Object.entries(updates)) if (u.phase === 'failed') next[id] = u.at;
    setDismissed(next);
    saveDismissed(next);
  }

  if (!rows) {
    return error ? (
      <Banner tone="danger" title="Could not check for updates">
        {error}
      </Banner>
    ) : (
      <p className="sub" role="status">
        Checking registries...
      </p>
    );
  }

  const failures = (results ?? []).filter((r) => !r.ok);
  const retryable = failedUpdates
    .map(([id]) => id)
    .filter((id) => rows.some((r) => r.id === id && statusOf(r) === 'update') && !inFlight.has(id));
  const checkedLabel = checkedAt ? `Checked ${relativeTime(checkedAt, now)}` : 'Not checked yet';
  const subtitle =
    rows.length === 0
      ? `No containers · ${checkedLabel}`
      : counts.current === rows.length
        ? `All ${rows.length} ${rows.length === 1 ? 'container is' : 'containers are'} on the newest image · ${checkedLabel}`
        : [
            counts.update > 0 && `${counts.update} behind`,
            counts.drift > 0 && `${counts.drift} off their pin`,
            counts.unknown > 0 && `${counts.unknown} unknown`,
            checkedLabel,
          ]
            .filter(Boolean)
            .join(' · ');

  // In-flight summary for the progress strip.
  const stripPhases = { downloading: 0, restarting: 0, queued: 0 };
  for (const id of inFlight) {
    const u = updates[id];
    const phase = isUpdateActive(u) ? u.phase : 'queued';
    if (phase === 'pulling') stripPhases.downloading += 1;
    else if (phase === 'stopping' || phase === 'starting') stripPhases.restarting += 1;
    else stripPhases.queued += 1;
  }
  const batchAll = new Set([...batch, ...inFlight]);
  const isDone = (id: string) => !inFlight.has(id) && (updates[id]?.phase === 'started' || updates[id]?.phase === 'failed');
  const batchDone = [...batchAll].filter(isDone).length;
  // The bar covers the whole batch, not just what is still running: a finished
  // container counts as complete, and no container's share ever goes backward
  // (a record briefly reading `queued` between steps must not undo its progress).
  if (inFlight.size === 0) bestShare.current.clear();
  let fraction = 0;
  for (const id of batchAll) {
    const u = updates[id];
    const step = isUpdateActive(u) ? (UPDATE_STEPS as readonly string[]).indexOf(u.phase) + 1 : 0;
    const now = isDone(id) ? 1 : step / (UPDATE_STEPS.length + 1);
    const share = Math.max(bestShare.current.get(id) ?? 0, now);
    bestShare.current.set(id, share);
    fraction += share;
  }
  fraction = batchAll.size > 0 ? fraction / batchAll.size : 0;
  const filtering = statusFilter !== null || query.trim() !== '';

  const columns: Column<UpdateRow>[] = [
    {
      key: 'id',
      label: 'Container',
      render: (_, row) => (
        <span className="wl-stack">
          <Link className="li__name" to={`/instances/${encodeURIComponent(row.id)}`}>
            {row.id}
          </Link>
          <span className="code-sm muted" title={row.image ?? undefined}>
            {row.image ? shortImage(row.image) : '-'}
          </span>
        </span>
      ),
    },
    { key: 'node', label: 'Node', mono: true },
    {
      key: 'status',
      label: 'Status',
      render: (_, row) => {
        const status = statusOf(row);
        const update = updates[row.id];
        if (rowInFlight(row.id)) {
          const waiting = update?.phase === 'started' && live[row.id]?.health === 'starting' && !inFlight.has(row.id);
          const phase = stepOf(update, !!waiting);
          const step = phase === 'queued' ? 0 : UPDATE_STEPS.indexOf(phase) + 1;
          const label = waiting ? 'Waiting for the health check' : STEP_LABEL[phase];
          return <StatusBadge status="updating" label={step > 0 ? `${label}, step ${step} of ${UPDATE_STEPS.length}` : label} />;
        }
        return (
          <span className="wl-stack">
            {status === 'update' ? (
              <Tag tone="brand">Update available</Tag>
            ) : status === 'drift' ? (
              <StatusBadge status="degraded" label="Not on its pin" />
            ) : status === 'unknown' ? (
              <StatusBadge status="stopped" label="Unknown" />
            ) : (
              <StatusBadge status="healthy" label="Up to date" />
            )}
            {status === 'unknown' && row.error && (
              <span className="sub" title={row.error}>
                {row.error}{' '}
                {AUTH_ERROR.test(row.error) && (
                  <button type="button" className="wl-link" onClick={() => setAccountsOpen(true)}>
                    Add registry login
                  </button>
                )}
              </span>
            )}
            <AutoUpdateNote row={row} now={now} />
            {status === 'drift' && (
              <Link className="lnk sub" to={`/instances/${encodeURIComponent(row.id)}`}>
                Redeploy to apply the pin, or repin to what runs
              </Link>
            )}
          </span>
        );
      },
    },
    { key: 'version', label: 'Running to latest', render: (_, row) => <VersionCell row={row} status={statusOf(row)} /> },
    {
      key: 'actions',
      label: 'Action',
      align: 'right',
      render: (_, row) => {
        const status = statusOf(row);
        const update = updates[row.id];
        const flight = rowInFlight(row.id);
        const failedVisible = update?.phase === 'failed' && dismissed[row.id] !== update.at;
        const recent = update?.phase === 'started' && nowSecs - update.at < RECENT_RESULT_SECS;
        if (flight) return null;
        return (
          <span className="wl-stack wl-stack--end">
            {recent && update && <Tag tone="ok">{`Updated ${relativeTime(update.at, now)}`}</Tag>}
            {failedVisible && (
              <span className="wl-danger" title={update.error}>
                <Icon name="x" size={14} /> Failed
              </span>
            )}
            {status === 'drift' && (
              <Button variant="ghost" icon="lock" label={`Move the pin of ${row.id} to the running digest`} title="The registry serves what runs: record it as the pin, without redeploying" disabled={busy !== null} onClick={() => void repin(row.id)}>
                Repin
              </Button>
            )}
            {status === 'update' && (
              <Button variant="ghost" icon={failedVisible ? 'refresh' : 'download'} label={`${failedVisible ? 'Retry' : 'Update'} ${row.id}`} disabled={busy === row.id || busy === 'bulk'} onClick={() => void startUpdate([row.id])}>
                {failedVisible ? 'Retry' : 'Update'}
              </Button>
            )}
          </span>
        );
      },
    },
  ];

  return (
    <div className="sec wl-page">
      <div className="upd-head">
        <PageHeader
          eyebrow="System"
          title="Image updates"
          sub={subtitle}
          actions={
            <>
              <Button icon="lock" disabled={busy !== null || unpinned.length === 0} title="Record what each unpinned container runs as its pin, so it cannot drift on a later restart" onClick={() => void runPin()}>
                {`Pin digests (${unpinned.length})`}
              </Button>
              <Button variant="ghost" icon="refresh" loading={checking || refreshing} disabled={refreshing} title="Ask the registries now. They are also checked on a timer." onClick={() => void refresh()}>
                {refreshing ? 'Checking registries' : 'Refresh'}
              </Button>
              <Button variant="primary" icon="download" disabled={busy !== null || behindIdle.length === 0} loading={busy === 'bulk'} onClick={() => void startUpdate(behindIdle.map((r) => r.id))}>
                  {`Update all behind (${behindIdle.length})`}
                </Button>
            </>
          }
        />
      </div>

      {error && (
        <Banner tone="danger" title="Something went wrong" onClose={() => setError(null)}>
          {error}
        </Banner>
      )}

      {failedUpdates.length > 0 && (
        <Banner
          tone="danger"
          title={`${failedUpdates.length} ${failedUpdates.length === 1 ? 'update' : 'updates'} failed`}
          action={retryable.length > 0 ? 'Retry failed' : undefined}
          onAction={() => void startUpdate(retryable)}
          onClose={dismissFailures}
        >
          {failedUpdates
            .slice(0, 5)
            .map(([id, u]) => `${id}: ${u.error ?? 'failed'}`)
            .join('. ')}
          {failedUpdates.length > 5 ? `. And ${failedUpdates.length - 5} more.` : ''}
        </Banner>
      )}

      {results && (
        <Banner
          tone={failures.length === 0 ? 'ok' : 'warn'}
          title={results.length === 0 ? 'Nothing to pin' : `${results.length - failures.length} of ${results.length} succeeded`}
          onClose={() => setResults(null)}
        >
          {failures.map((f) => `${f.id}: ${f.error ?? 'failed'}`).join('. ')}
        </Banner>
      )}

      <SelfUpdatePanel />

      {inFlight.size > 0 && (
        <Panel title={`Updating ${batchDone} of ${batchAll.size}`}>
          <div className="wl-bar" role="progressbar" aria-label="Overall update progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(fraction * 100)}>
            <span style={{ width: `${fraction * 100}%` }} />
          </div>
          <p className="sub">
            {[
              stripPhases.downloading > 0 && `${stripPhases.downloading} downloading`,
              stripPhases.restarting > 0 && `${stripPhases.restarting} restarting`,
              stripPhases.queued > 0 && `${stripPhases.queued} queued`,
            ]
              .filter(Boolean)
              .join(' · ')}
            . Old containers keep serving until their new image is downloaded, one download and one restart at a time per node. It is safe to leave this page.
          </p>
        </Panel>
      )}

      <section className="sec" aria-labelledby="inst-h">
        <div className="sec__h">
          <h2 className="h2" id="inst-h">
            Containers
          </h2>
          <div className="chips upd-chips" role="group" aria-label="Filter by status">
            <Chip label="All" count={rows.length} selected={statusFilter === null} onClick={() => setStatusFilter(null)} />
            {FILTERS.map((f) => (
              <Chip key={f.status} label={f.label} count={counts[f.status]} selected={statusFilter === f.status} onClick={() => setStatusFilter(statusFilter === f.status ? null : f.status)} />
            ))}
          </div>
        </div>
        <TextField label="Filter by container, image or node" type="search" value={query} onChange={(e) => setQuery(e.target.value)} />

        {visibleRows.length === 0 ? (
          <EmptyState
            icon="download"
            title={rows.length === 0 ? 'Nothing is running yet' : 'No containers match'}
            action={
              filtering ? (
                <Button
                  onClick={() => {
                    setStatusFilter(null);
                    setQuery('');
                  }}
                >
                  Clear filters
                </Button>
              ) : undefined
            }
          >
            {rows.length === 0 ? 'Deploy a stack and its images are checked here.' : 'Try another filter.'}
          </EmptyState>
        ) : (
          <DataTable className="upd-table" caption="Image updates" columns={columns} rows={visibleRows} />
        )}
      </section>

      <Panel
        title="Registry accounts"
        actions={
          <Button icon="key" onClick={() => setAccountsOpen(true)}>
            Manage registry accounts
          </Button>
        }
      >
        <p className="sub">Used for private images and higher pull limits.</p>
        {accounts.length > 0 ? (
          <div className="list">
            {accounts.map((a) => (
              <div className="li" key={a.server}>
                <div className="li__main">
                  <span className="li__name mono">{a.server}</span>
                  <span className="li__meta">{a.username}</span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="sub">No registry logins stored yet.</p>
        )}
      </Panel>

      <RegistryAccounts open={accountsOpen} accounts={accounts} onClose={() => setAccountsOpen(false)} onChanged={() => void loadAccounts()} />
    </div>
  );
}
