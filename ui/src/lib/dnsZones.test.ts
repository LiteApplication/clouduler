import { describe, expect, it } from 'vitest';
import type { ClusterConfig } from '../api/types';
import { blankRow, withZoneRows, zoneRows } from './dnsZones';

const base = { cloudflare: { zones: ['example.com'] }, dns: null } as unknown as ClusterConfig;

describe('dns zone rows', () => {
  it('lists Cloudflare zones first, then the other providers', () => {
    const cfg = {
      ...base,
      dns: { zones: [{ name: 'example.net', provider: 'desec' }] },
    } as unknown as ClusterConfig;
    expect(zoneRows(cfg).map((r) => [r.name, r.provider])).toEqual([
      ['example.com', 'cloudflare'],
      ['example.net', 'desec'],
    ]);
  });

  it('splits rows back into the two config sections', () => {
    const rows = [
      ...zoneRows(base),
      { ...blankRow(), name: ' corp.example ', provider: 'rfc2136' as const, server: 'ns1', key_name: 'k', algorithm: '', url: 'https://x' },
    ];
    const cfg = withZoneRows(base, rows);
    expect(cfg.cloudflare).toEqual({ zones: ['example.com'] });
    expect(cfg.dns).toEqual({
      zones: [{ name: 'corp.example', provider: 'rfc2136', server: 'ns1', key_name: 'k', algorithm: null, url: null }],
    });
  });

  it('turns a section off when it has no zones left', () => {
    expect(withZoneRows(base, []).cloudflare).toBeNull();
    expect(withZoneRows(base, []).dns).toBeNull();
  });

  it('drops settings that do not belong to the chosen provider', () => {
    const cfg = withZoneRows(base, [
      { ...blankRow(), name: 'hook.example', provider: 'webhook', url: ' https://dns.example/hook ', server: 'ns1' },
    ]);
    expect(cfg.dns?.zones[0]).toEqual({
      name: 'hook.example',
      provider: 'webhook',
      server: null,
      key_name: null,
      algorithm: null,
      url: 'https://dns.example/hook',
    });
  });
});
