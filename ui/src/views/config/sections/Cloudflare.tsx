import { useEffect, useState } from 'react';
import { api, ApiError } from '../../../api/client';
import type { CloudflareTokenStatus, DnsZoneSecretStatus } from '../../../api/types';
import { Icon } from '../../../components/Icon';
import { SelectField, TextField } from '../../../components/FormFields';
import {
  blankRow,
  PROVIDERS,
  TSIG_ALGORITHMS,
  withZoneRows,
  zoneRows,
  type ZoneProvider,
  type ZoneRow,
} from '../../../lib/dnsZones';
import type { SectionProps } from './types';

export function CloudflareSection({ draft, setDraft, disabled }: SectionProps) {
  const rows = zoneRows(draft);
  const setRows = (next: ZoneRow[]) => setDraft(withZoneRows(draft, next));
  const patch = (i: number, change: Partial<ZoneRow>) =>
    setRows(rows.map((row, at) => (at === i ? { ...row, ...change } : row)));

  return (
    <div className="card">
      {rows.map((row, i) => (
        <div key={i} className="field">
          <TextField
            id={`dns-zone-${i}-name`}
            label="Zone"
            value={row.name}
            onChange={(name) => patch(i, { name })}
            hint="e.g. example.com"
            disabled={disabled}
          />
          <SelectField<ZoneProvider>
            id={`dns-zone-${i}-provider`}
            label="Provider"
            value={row.provider}
            onChange={(provider) => patch(i, { provider })}
            options={PROVIDERS}
            configKey="dns.zones"
            disabled={disabled}
          />
          {row.provider === 'rfc2136' && (
            <>
              <TextField
                id={`dns-zone-${i}-server`}
                label="Server"
                value={row.server ?? ''}
                onChange={(server) => patch(i, { server })}
                hint="host or host:port"
                disabled={disabled}
              />
              <TextField
                id={`dns-zone-${i}-key-name`}
                label="Key name"
                value={row.key_name ?? ''}
                onChange={(key_name) => patch(i, { key_name })}
                disabled={disabled}
              />
              <SelectField
                id={`dns-zone-${i}-algorithm`}
                label="Algorithm"
                value={row.algorithm ?? 'hmac-sha256'}
                onChange={(algorithm) => patch(i, { algorithm })}
                options={TSIG_ALGORITHMS.map((a) => ({ value: a, label: a }))}
                disabled={disabled}
              />
            </>
          )}
          {row.provider === 'webhook' && (
            <TextField
              id={`dns-zone-${i}-url`}
              label="URL"
              value={row.url ?? ''}
              onChange={(url) => patch(i, { url })}
              hint="https://..."
              disabled={disabled}
            />
          )}
          {row.provider !== 'cloudflare' && <ZoneSecret row={row} index={i} disabled={disabled} />}
          <div className="btn-row" style={{ marginTop: 8 }}>
            <button className="btn-secondary" onClick={() => setRows(rows.filter((_, at) => at !== i))} disabled={disabled}>
              <Icon name="trash" /> Remove
            </button>
          </div>
        </div>
      ))}
      <div className="btn-row">
        <button onClick={() => setRows([...rows, blankRow()])} disabled={disabled}>
          <Icon name="plus" /> Add zone
        </button>
      </div>
      {/* Secrets are their own sealed values, independent of the config draft
          (see CloudflareToken and ZoneSecret). The Cloudflare token stays
          settable with no Cloudflare zone yet, so it can be staged ahead. */}
      {(rows.length === 0 || rows.some((r) => r.provider === 'cloudflare')) && <CloudflareToken disabled={disabled} />}
    </div>
  );
}

const SECRET_LABEL: Record<string, { label: string; placeholder: string }> = {
  desec: { label: 'API token', placeholder: 'deSEC token' },
  rfc2136: { label: 'TSIG key', placeholder: 'base64 key' },
  webhook: { label: 'Bearer secret', placeholder: 'sent as Authorization: Bearer' },
};

/**
 * A zone's write-only secret (API token, TSIG key), written by its own endpoint
 * the moment Save is pressed rather than on Apply: like the Cloudflare token it
 * is a sealed cluster secret, not a config value that can be diffed or rolled
 * back, and submitting a new one rotates it.
 */
function ZoneSecret({ row, index, disabled }: { row: ZoneRow; index: number; disabled: boolean }) {
  const zone = row.name.trim();
  const text = SECRET_LABEL[row.provider];
  const [status, setStatus] = useState<DnsZoneSecretStatus | null>(null);
  const [secret, setSecret] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Debounced, so typing a zone name does not ask once per keystroke.
  useEffect(() => {
    setStatus(null);
    if (!zone) return;
    const timer = setTimeout(() => {
      api
        .dnsZoneSecret(zone)
        .then(setStatus)
        .catch(() => setStatus(null));
    }, 400);
    return () => clearTimeout(timer);
  }, [zone]);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.setDnsZoneSecret(zone, secret.trim());
      setSecret('');
      setStatus(await api.dnsZoneSecret(zone));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'could not save the secret');
    } finally {
      setBusy(false);
    }
  };

  const id = `dns-zone-${index}-secret`;
  return (
    <div className="field">
      <label htmlFor={id}>{text.label}</label>
      <input
        id={id}
        type="password"
        value={secret}
        onChange={(e) => setSecret(e.target.value)}
        placeholder={text.placeholder}
        autoComplete="new-password"
        disabled={disabled || busy || !zone}
      />
      {error && (
        <span className="field-error">
          <Icon name="alert-circle" /> {error}
        </span>
      )}
      <div className="btn-row" style={{ marginTop: 8 }}>
        <button onClick={save} disabled={disabled || busy || !zone || secret.trim().length === 0}>
          {busy ? <span className="spinner" /> : <Icon name="key" />}
          {busy ? 'Saving...' : status?.configured ? 'Rotate' : 'Save'}
        </button>
      </div>
    </div>
  );
}

/**
 * The Cloudflare API token, set here rather than by naming a file the operator
 * has to create over ssh first.
 *
 * It sits outside the config draft on purpose. The token is written by its own
 * endpoint the moment Save is pressed, not on Apply, because it is not a config
 * value that can be diffed or rolled back. Sealed and replicated as a cluster
 * secret, so every node has it, and can be rotated at any time by submitting a
 * new one; it just overwrites the old.
 */
function CloudflareToken({ disabled }: { disabled: boolean }) {
  const [status, setStatus] = useState<CloudflareTokenStatus | null>(null);
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .cloudflareToken()
      .then(setStatus)
      .catch(() => setStatus(null));
  }, []);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.setCloudflareToken(token.trim());
      setToken('');
      setStatus(await api.cloudflareToken());
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'could not save the token');
    } finally {
      setBusy(false);
    }
  };

  if (!status) {
    return (
      <p className="loading">
        <span className="spinner" /> Checking the API token...
      </p>
    );
  }

  return (
    <div className="field">
      <label htmlFor="cf-token">Cloudflare API token</label>
      <input
        id="cf-token"
        type="password"
        value={token}
        onChange={(e) => setToken(e.target.value)}
        placeholder="Cloudflare API token"
        autoComplete="new-password"
        disabled={disabled || busy}
      />
      {error && (
        <span className="field-error">
          <Icon name="alert-circle" /> {error}
        </span>
      )}
      <div className="btn-row" style={{ marginTop: 8 }}>
        <button onClick={save} disabled={disabled || busy || token.trim().length === 0}>
          {busy ? <span className="spinner" /> : <Icon name="key" />}
          {busy ? 'Saving...' : status.configured ? 'Rotate token' : 'Save token'}
        </button>
      </div>
    </div>
  );
}
