import { useEffect, useState } from 'react';
import { api } from '../../../api/client';
import type { LogShipConfig, LogShipStatus, LoggingConfig } from '../../../api/types';
import { CheckboxField, KeyValueList, NumberField, SelectField, TextField } from '../../../components/FormFields';
import { Tag } from '../../../ds';
import type { SectionProps } from './types';

export const DEFAULT_LOGGING: LoggingConfig = { driver: 'json-file', max_size: '10m', max_file: 3, ship: null };

const BLANK_SHIP: LogShipConfig = {
  type: 'loki',
  enabled: true,
  url: null,
  tenant: null,
  address: null,
  protocol: 'udp',
  facility: 'user',
  auth_secret: null,
  labels: {},
};

const FACILITIES = [
  'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp',
  'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7',
] as const;

export function LoggingSection({ draft, setDraft, disabled, original }: SectionProps) {
  const l = draft.logging ?? DEFAULT_LOGGING;
  const set = (patch: Partial<LoggingConfig>) => setDraft({ ...draft, logging: { ...l, ...patch } });
  const ship = l.ship ?? null;
  const setShip = (patch: Partial<LogShipConfig>) => set({ ship: { ...(ship ?? BLANK_SHIP), ...patch } });

  return (
    <div className="card">
      <SelectField<LoggingConfig['driver']>
        id="logging-driver"
        label="Log driver"
        value={l.driver}
        onChange={(driver) => set({ driver })}
        options={[
          { value: 'json-file', label: 'json-file' },
          { value: 'local', label: 'local' },
        ]}
        configKey="logging.driver"
        disabled={disabled}
      />
      <TextField
        id="logging-max-size"
        label="Largest log file"
        value={l.max_size}
        onChange={(max_size) => set({ max_size })}
        hint="e.g. 10m"
        configKey="logging.max_size"
        disabled={disabled}
      />
      <NumberField
        id="logging-max-file"
        label="Files kept"
        value={l.max_file}
        onChange={(max_file) => set({ max_file })}
        configKey="logging.max_file"
        disabled={disabled}
      />
      <CheckboxField
        id="logging-ship"
        label="Send logs elsewhere"
        value={ship != null}
        onChange={(on) => set({ ship: on ? { ...BLANK_SHIP } : null })}
        configKey="logging.ship"
        disabled={disabled}
      />
      {ship && (
        <>
          <SelectField<LogShipConfig['type']>
            id="logging-ship-type"
            label="Sink"
            value={ship.type}
            onChange={(type) => setShip({ type })}
            options={[
              { value: 'loki', label: 'Loki' },
              { value: 'syslog', label: 'Syslog' },
            ]}
            configKey="logging.ship.type"
            disabled={disabled}
          />
          <CheckboxField
            id="logging-ship-enabled"
            label="Sending"
            value={ship.enabled}
            onChange={(enabled) => setShip({ enabled })}
            configKey="logging.ship.enabled"
            disabled={disabled}
          />
          {ship.type === 'loki' ? (
            <>
              <TextField
                id="logging-ship-url"
                label="Loki URL"
                value={ship.url ?? ''}
                onChange={(url) => setShip({ url: url || null })}
                hint="e.g. https://loki.example.org"
                configKey="logging.ship.url"
                disabled={disabled}
              />
              <TextField
                id="logging-ship-tenant"
                label="Tenant"
                value={ship.tenant ?? ''}
                onChange={(tenant) => setShip({ tenant: tenant || null })}
                configKey="logging.ship.tenant"
                disabled={disabled}
              />
              <TextField
                id="logging-ship-auth"
                label="Auth secret"
                value={ship.auth_secret ?? ''}
                onChange={(auth_secret) => setShip({ auth_secret: auth_secret || null })}
                hint="secret name"
                configKey="logging.ship.auth_secret"
                disabled={disabled}
              />
            </>
          ) : (
            <>
              <TextField
                id="logging-ship-address"
                label="Syslog address"
                value={ship.address ?? ''}
                onChange={(address) => setShip({ address: address || null })}
                hint="host:port"
                configKey="logging.ship.address"
                disabled={disabled}
              />
              <SelectField<LogShipConfig['protocol']>
                id="logging-ship-protocol"
                label="Protocol"
                value={ship.protocol}
                onChange={(protocol) => setShip({ protocol })}
                options={[
                  { value: 'udp', label: 'UDP' },
                  { value: 'tcp', label: 'TCP' },
                  { value: 'tls', label: 'TLS' },
                ]}
                configKey="logging.ship.protocol"
                disabled={disabled}
              />
              <SelectField<LogShipConfig['facility']>
                id="logging-ship-facility"
                label="Facility"
                value={ship.facility}
                onChange={(facility) => setShip({ facility })}
                options={FACILITIES.map((f) => ({ value: f, label: f }))}
                configKey="logging.ship.facility"
                disabled={disabled}
              />
            </>
          )}
          <KeyValueList
            entries={Object.entries(ship.labels ?? {})}
            onChange={(entries) => setShip({ labels: Object.fromEntries(entries) })}
            keyLabel="Extra label"
            valueLabel="Value"
            disabled={disabled}
          />
          {original.logging?.ship && <ShipStatus />}
        </>
      )}
    </div>
  );
}

const count = new Intl.NumberFormat('en');

/** Counters of the node serving the page; refreshed every 10 s. */
function ShipStatus() {
  const [status, setStatus] = useState<LogShipStatus | null>(null);
  useEffect(() => {
    let alive = true;
    const load = () =>
      api.logShipStatus().then((s) => alive && setStatus(s)).catch(() => undefined);
    load();
    const timer = setInterval(load, 10_000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);
  if (!status) return null;
  return (
    <p className="cl-sm" data-testid="log-ship-status">
      <Tag tone={status.enabled ? 'ok' : undefined}>{status.enabled ? 'On' : 'Off'}</Tag>{' '}
      Sent {count.format(status.sent)} · Dropped {count.format(status.dropped)}
      <span className="cl-muted"> · {status.node}</span>
      {status.last_error && <Tag tone="danger">{status.last_error}</Tag>}
    </p>
  );
}
