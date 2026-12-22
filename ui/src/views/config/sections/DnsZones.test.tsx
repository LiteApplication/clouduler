import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { ClusterConfig } from '../../../api/types';
import { CloudflareSection } from './Cloudflare';

vi.mock('../../../api/client', () => ({
  ApiError: class extends Error {},
  api: {
    cloudflareToken: () => Promise.resolve({ configured: false }),
    dnsZoneSecret: () => Promise.resolve({ configured: false }),
    setDnsZoneSecret: () => Promise.resolve(),
  },
}));

let latest: ClusterConfig;
function Harness({ initial }: { initial: ClusterConfig }) {
  const [draft, setDraft] = useState(initial);
  latest = draft;
  return <CloudflareSection draft={draft} setDraft={setDraft} disabled={false} original={draft} />;
}

const base = { cloudflare: null, dns: null } as unknown as ClusterConfig;

describe('DNS zones section', () => {
  it('stores a non-Cloudflare zone under dns and leaves cloudflare off', () => {
    render(<Harness initial={base} />);
    fireEvent.click(screen.getByText('Add zone'));
    fireEvent.change(screen.getByLabelText('Zone'), { target: { value: 'corp.example' } });
    fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'rfc2136' } });
    fireEvent.change(screen.getByLabelText('Server'), { target: { value: 'ns1.corp.example' } });
    fireEvent.change(screen.getByLabelText('Key name'), { target: { value: 'clouduler' } });
    expect(latest.cloudflare).toBeNull();
    expect(latest.dns?.zones[0]).toMatchObject({
      name: 'corp.example',
      provider: 'rfc2136',
      server: 'ns1.corp.example',
      key_name: 'clouduler',
    });
    expect(screen.getByLabelText('TSIG key')).toBeTruthy();
  });

  it('keeps Cloudflare zones where they were and offers its token', async () => {
    render(<Harness initial={{ cloudflare: { zones: ['example.com'] }, dns: null } as unknown as ClusterConfig} />);
    expect((screen.getByLabelText('Zone') as HTMLInputElement).value).toBe('example.com');
    expect(await screen.findByLabelText('Cloudflare API token')).toBeTruthy();
    fireEvent.click(screen.getByText('Remove'));
    expect(latest.cloudflare).toBeNull();
  });
});
