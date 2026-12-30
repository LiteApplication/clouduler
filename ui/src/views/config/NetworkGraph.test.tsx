import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { ClusterConfig } from '../../api/types';
import { NetworksSection, renameNetworkInDraft } from './sections';

vi.mock('../../state/store', () => ({ useClusterState: () => ({ stacks: {} }) }));

let latest: ClusterConfig;
function Harness({ initial }: { initial: ClusterConfig }) {
  const [draft, setDraft] = useState(initial);
  latest = draft;
  return <NetworksSection draft={draft} setDraft={setDraft} disabled={false} original={initial} />;
}

const base = {
  cluster: { name: 'home', network: 'lan' },
  networks: {
    lan: { type: 'private', subnet: '192.168.1.0/24', domain: null },
    tun: { type: 'private', subnet: '10.9.0.0/24', domain: null },
  },
  nodes: { n1: { network: {}, drives: {} } },
} as unknown as ClusterConfig;

const openNet = (name: string) => {
  const node = screen.getByLabelText(`${name} network settings`);
  fireEvent.pointerDown(node, { clientX: 10, clientY: 10, button: 0, pointerId: 1 });
  fireEvent.pointerUp(node, { clientX: 10, clientY: 10, button: 0, pointerId: 1 });
};

describe('network access graph', () => {
  it('opens the settings sheet when a node is clicked', () => {
    render(<Harness initial={base} />);
    expect(screen.queryByRole('dialog')).toBeNull();
    openNet('lan');
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(document.querySelector('#net-lan-type')).toBeTruthy();
  });

  it('does not open the sheet after a drag', () => {
    render(<Harness initial={base} />);
    const node = screen.getByLabelText('lan network settings');
    // jsdom has no PointerEvent, so build mouse events carrying the pointer types.
    const fire = (type: string, x: number) =>
      fireEvent(node, new MouseEvent(type, { bubbles: true, clientX: x, clientY: 10, button: 0 }));
    fire('pointerdown', 10);
    fire('pointermove', 40);
    fire('pointerup', 40);
    expect(screen.queryByRole('dialog')).toBeNull();
    openNet('lan');
    expect(screen.getByRole('dialog')).toBeTruthy();
  });

  it('opens the sheet from the keyboard', () => {
    render(<Harness initial={base} />);
    fireEvent.keyDown(screen.getByLabelText('lan network settings'), { key: 'Enter' });
    expect(screen.getByRole('dialog')).toBeTruthy();
  });

  it('toggles the per-network DNS switch', () => {
    const initial = {
      ...base,
      proxy: { enabled: true, dns_server: { enabled: true, networks: [], port: 53 } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    openNet('lan');
    const sw = screen.getByRole('switch', { name: 'Serve cluster DNS on this network' });
    expect(sw.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(sw);
    expect(latest.proxy.dns_server!.networks).toEqual(['tun']);
  });

  it('returns a network with links to unrestricted', () => {
    const initial = {
      ...base,
      networks: { ...base.networks, lan: { ...base.networks.lan, access: ['tun'] } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    openNet('lan');
    fireEvent.click(screen.getByText('Unrestricted host firewall'));
    expect('access' in latest.networks.lan).toBe(false);
  });

  it('sets who skips login on a link, and forgets it with the link', () => {
    const initial = {
      ...base,
      networks: { ...base.networks, lan: { ...base.networks.lan, access: ['tun'] } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    fireEvent.click(screen.getByTestId('edge-lan-tun'));
    const containers = () => screen.getByRole('switch', { name: 'Containers skip login' });
    expect(containers().getAttribute('aria-checked')).toBe('true');
    fireEvent.click(containers());
    fireEvent.click(screen.getByRole('switch', { name: 'Other requests skip login' }));
    expect(latest.networks.lan.login_bypass).toEqual({ tun: { containers: false, others: true } });
    fireEvent.click(containers());
    fireEvent.click(screen.getByRole('switch', { name: 'Other requests skip login' }));
    expect('login_bypass' in latest.networks.lan).toBe(false);
    fireEvent.click(containers());
    fireEvent.click(screen.getByRole('button', { name: 'Delete link' }));
    expect('login_bypass' in latest.networks.lan).toBe(false);
  });

  it('drops the links to a removed network', () => {
    const initial = {
      ...base,
      networks: { ...base.networks, lan: { ...base.networks.lan, access: ['tun'], shortcut: { tun: false } } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    openNet('tun');
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    expect(latest.networks.lan.access).toEqual([]);
    expect('shortcut' in latest.networks.lan).toBe(false);
  });

  it('deletes a link from its sheet', () => {
    const initial = {
      ...base,
      networks: { ...base.networks, lan: { ...base.networks.lan, access: ['tun'] } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    fireEvent.click(screen.getByTestId('edge-lan-tun'));
    fireEvent.click(screen.getByRole('button', { name: 'Delete link' }));
    expect(latest.networks.lan.access).toEqual([]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('toggles the DNS shortcut from the link sheet', () => {
    const initial = {
      ...base,
      networks: { ...base.networks, lan: { ...base.networks.lan, access: ['tun'] } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    fireEvent.keyDown(screen.getByTestId('edge-lan-tun'), { key: 'Enter' });
    fireEvent.click(screen.getByRole('switch', { name: 'DNS shortcut' }));
    expect(latest.networks.lan.shortcut).toEqual({ tun: false });
    expect(latest.networks.lan.access).toEqual(['tun']);
  });

  it('styles the arrow by the shortcut set in the link sheet', () => {
    const initial = {
      ...base,
      networks: { ...base.networks, lan: { ...base.networks.lan, access: ['tun'] } },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    const drawn = (state: string) =>
      screen.getByTestId('edge-lan-tun').parentElement!.querySelector(`[data-shortcut="${state}"]`);
    expect(drawn('on')).toBeTruthy();
    fireEvent.click(screen.getByTestId('edge-lan-tun'));
    const sw = screen.getByRole('switch', { name: 'DNS shortcut' });
    expect(sw.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(sw);
    expect(latest.networks.lan.shortcut).toEqual({ tun: false });
    expect(drawn('off')).toBeTruthy();
    fireEvent.click(screen.getByRole('switch', { name: 'DNS shortcut' }));
    expect('shortcut' in latest.networks.lan).toBe(false);
  });

  it('styles a container network edge by its shortcut setting', () => {
    const initial = {
      ...base,
      networks: {
        ...base.networks,
        ctn: {
          type: 'container', subnet: '100.64.0.0/10', domain: null, access: ['tun'], shortcut: { tun: false },
          container: { stack: 's', service: 'r', hosts: [], open_ports: [], proxy: true },
        },
      },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    expect(screen.getByTestId('edge-ctn-tun').parentElement!.querySelector('[data-shortcut="off"]')).toBeTruthy();
  });

  it('rewrites shortcut keys on rename', () => {
    const draft = {
      ...base,
      web: { network: 'lan' },
      networks: { lan: { ...base.networks.lan, shortcut: { tun: false } }, tun: base.networks.tun },
    } as unknown as ClusterConfig;
    expect(renameNetworkInDraft(draft, 'tun', 'vpn').networks.lan.shortcut).toEqual({ vpn: false });
  });

  it('rewrites cluster.network when the cluster network is renamed', () => {
    const draft = { ...base, web: { network: 'lan' } } as unknown as ClusterConfig;
    expect(renameNetworkInDraft(draft, 'lan', 'core').cluster.network).toBe('core');
    expect(renameNetworkInDraft(draft, 'tun', 'vpn').cluster.network).toBe('lan');
  });

  it('offers only private unmanaged networks as the cluster network', () => {
    const initial = {
      ...base,
      networks: {
        ...base.networks,
        over: { type: 'private', subnet: '10.8.0.0/24', domain: null, managed: true },
        wan: { type: 'public', subnet: null, domain: null },
      },
    } as unknown as ClusterConfig;
    render(<Harness initial={initial} />);
    const select = document.querySelector('#cluster-network') as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(['lan', 'tun']);
    fireEvent.change(select, { target: { value: 'tun' } });
    expect(latest.cluster).toEqual({ name: 'home', network: 'tun' });
  });

  it('locks removal, type and Managed on the cluster network only', () => {
    render(<Harness initial={base} />);
    openNet('lan');
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
    expect(document.querySelector('#net-lan-type')).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'Managed (VXLAN)' })).toBeDisabled();
  });

  it('rewrites access entries on rename', () => {
    const draft = {
      ...base,
      web: { network: 'lan' },
      networks: {
        lan: { ...base.networks.lan, access: ['tun'] },
        tun: { ...base.networks.tun, access: ['lan'] },
      },
    } as unknown as ClusterConfig;
    const next = renameNetworkInDraft(draft, 'tun', 'vpn');
    expect(next.networks.lan.access).toEqual(['vpn']);
    expect(next.networks.vpn.access).toEqual(['lan']);
    expect(next.networks.tun).toBeUndefined();
  });

  it('rewrites the DNS server list on rename', () => {
    const draft = {
      ...base,
      web: { network: 'lan' },
      proxy: { enabled: true, dns_server: { enabled: true, networks: ['tun'], port: 53 } },
    } as unknown as ClusterConfig;
    expect(renameNetworkInDraft(draft, 'tun', 'vpn').proxy.dns_server!.networks).toEqual(['vpn']);
  });
});
