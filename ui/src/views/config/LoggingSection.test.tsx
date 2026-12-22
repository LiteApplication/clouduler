import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import type { ClusterConfig } from '../../api/types';
import shapes from '../../api/__fixtures__/api-shapes.json';
import { normalizeConfig } from '../../lib/configNormalize';
import { LoggingSection } from './sections';

let latest: ClusterConfig;

function Harness({ initial }: { initial: Partial<ClusterConfig> }) {
  const [draft, setDraft] = useState({ ...initial } as ClusterConfig);
  latest = draft;
  return <LoggingSection draft={draft} setDraft={setDraft} disabled={false} original={draft} />;
}

describe('LoggingSection', () => {
  it('shows the defaults when the config has no logging block', () => {
    render(<Harness initial={{}} />);
    expect((screen.getByLabelText('Largest log file') as HTMLInputElement).value).toBe('10m');
    expect((screen.getByLabelText('Files kept') as HTMLInputElement).value).toBe('3');
    expect(screen.queryByLabelText('Loki URL')).toBeNull();
  });

  it('edits the size caps', () => {
    render(<Harness initial={{}} />);
    fireEvent.change(screen.getByLabelText('Largest log file'), { target: { value: '50m' } });
    fireEvent.change(screen.getByLabelText('Files kept'), { target: { value: '5' } });
    expect(latest.logging?.max_size).toBe('50m');
    expect(latest.logging?.max_file).toBe(5);
  });

  it('turns shipping on for Loki, then switches to syslog', () => {
    render(<Harness initial={{}} />);
    fireEvent.click(screen.getByRole('switch', { name: 'Send logs elsewhere' }));
    expect(latest.logging?.ship?.type).toBe('loki');
    fireEvent.change(screen.getByLabelText('Loki URL'), { target: { value: 'https://loki.example.org' } });
    expect(latest.logging?.ship?.url).toBe('https://loki.example.org');

    fireEvent.change(screen.getByLabelText('Sink'), { target: { value: 'syslog' } });
    expect(screen.queryByLabelText('Loki URL')).toBeNull();
    fireEvent.change(screen.getByLabelText('Syslog address'), { target: { value: 'logs.example.org:6514' } });
    fireEvent.change(screen.getByLabelText('Protocol'), { target: { value: 'tls' } });
    expect(latest.logging?.ship).toMatchObject({ type: 'syslog', address: 'logs.example.org:6514', protocol: 'tls' });

    fireEvent.click(screen.getByRole('switch', { name: 'Send logs elsewhere' }));
    expect(latest.logging?.ship).toBeNull();
  });

  it('does not read an omitted ship block as a change', () => {
    const base = shapes.clusterConfig as unknown as ClusterConfig;
    expect(normalizeConfig({ ...base, logging: { driver: 'json-file', max_size: '10m', max_file: 3 } }).logging?.ship).toBeNull();
    const withShip = {
      ...base,
      logging: { driver: 'local', max_size: '1g', max_file: 2, ship: { type: 'loki', enabled: true, url: 'http://l', protocol: 'udp', facility: 'user' } },
    } as unknown as ClusterConfig;
    const ship = normalizeConfig(withShip).logging?.ship;
    expect(ship?.tenant).toBeNull();
    expect(ship?.labels).toEqual({});
  });
});
