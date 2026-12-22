// The DNS page edits one list of zones; the config keeps Cloudflare's in
// `cloudflare.zones` and every other provider's in `dns.zones`. These two
// functions convert between the two shapes.

import type { ClusterConfig, DnsProviderKind } from '../api/types';

export type ZoneProvider = 'cloudflare' | DnsProviderKind;

export interface ZoneRow {
  name: string;
  provider: ZoneProvider;
  server: string | null;
  key_name: string | null;
  algorithm: string | null;
  url: string | null;
}

export const PROVIDERS: { value: ZoneProvider; label: string }[] = [
  { value: 'cloudflare', label: 'Cloudflare' },
  { value: 'desec', label: 'deSEC' },
  { value: 'rfc2136', label: 'RFC 2136 (TSIG)' },
  { value: 'webhook', label: 'Webhook' },
];

export const TSIG_ALGORITHMS = ['hmac-sha256', 'hmac-sha384', 'hmac-sha512'];

export function blankRow(): ZoneRow {
  return { name: '', provider: 'cloudflare', server: null, key_name: null, algorithm: null, url: null };
}

export function zoneRows(cfg: ClusterConfig): ZoneRow[] {
  const cloudflare = (cfg.cloudflare?.zones ?? []).map((name) => ({ ...blankRow(), name }));
  const others = (cfg.dns?.zones ?? []).map((z) => ({
    name: z.name,
    provider: z.provider,
    server: z.server ?? null,
    key_name: z.key_name ?? null,
    algorithm: z.algorithm ?? null,
    url: z.url ?? null,
  }));
  return [...cloudflare, ...others];
}

/** Only the settings a provider takes survive, so switching provider never leaves stale ones behind. */
function settingsOf(row: ZoneRow) {
  const text = (v: string | null) => (v && v.trim() ? v.trim() : null);
  switch (row.provider) {
    case 'rfc2136':
      return { server: text(row.server), key_name: text(row.key_name), algorithm: text(row.algorithm), url: null };
    case 'webhook':
      return { server: null, key_name: null, algorithm: null, url: text(row.url) };
    default:
      return { server: null, key_name: null, algorithm: null, url: null };
  }
}

/** The config with its zone lists replaced by `rows`. No Cloudflare rows leaves `cloudflare` null, no others leaves `dns` null. */
export function withZoneRows(cfg: ClusterConfig, rows: ZoneRow[]): ClusterConfig {
  const cloudflare = rows.filter((r) => r.provider === 'cloudflare').map((r) => r.name.trim());
  const others = rows.filter((r) => r.provider !== 'cloudflare');
  return {
    ...cfg,
    cloudflare: cloudflare.length ? { ...(cfg.cloudflare ?? {}), zones: cloudflare } : null,
    dns: others.length
      ? {
          zones: others.map((r) => ({
            name: r.name.trim(),
            provider: r.provider as DnsProviderKind,
            ...settingsOf(r),
          })),
        }
      : null,
  };
}
