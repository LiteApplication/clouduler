import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { ClusterConfig } from '../../api/types';
import { NetworksSection, serviceNamesOf } from './sections';

vi.mock('../../state/store', () => ({
  useClusterState: () => ({ stacks: { netbird: { spec: 'services:\n  router: {}\n  other: {}\n' } } }),
}));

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
  nodes: { n1: { network: {}, drives: {} }, n2: { network: {}, drives: {} } },
} as unknown as ClusterConfig;

const openNet = (name: string) => {
  const node = screen.getByLabelText(`${name} network settings`);
  fireEvent.pointerDown(node, { clientX: 10, clientY: 10, button: 0, pointerId: 1 });
  fireEvent.pointerUp(node, { clientX: 10, clientY: 10, button: 0, pointerId: 1 });
};

describe('NetworksSection container kind', () => {
  it('initialises the container block on switch and drops it on switching away', () => {
    render(<Harness initial={base} />);
    openNet('tun');
    fireEvent.change(screen.getByLabelText('Network type', { selector: '#net-tun-type' }), { target: { value: 'container' } });
    expect(latest.networks.tun.type).toBe('container');
    expect(latest.networks.tun.container).toEqual({
      stack: '', service: '', hosts: [], open_ports: [], proxy: false,
    });
    expect(screen.getAllByLabelText('Hostname domain').length).toBeGreaterThan(0);
    fireEvent.change(document.querySelector('#net-tun-type')!, { target: { value: 'private' } });
    expect(latest.networks.tun.container).toBeUndefined();
  });

  it('writes the form fields into the draft', () => {
    render(<Harness initial={base} />);
    openNet('tun');
    fireEvent.change(document.querySelector('#net-tun-type')!, { target: { value: 'container' } });
    fireEvent.change(document.querySelector('#net-tun-container-stack')!, { target: { value: 'netbird' } });
    fireEvent.change(screen.getByLabelText('Router service'), { target: { value: 'router' } });
    fireEvent.change(screen.getByLabelText('Routed address ranges'), { target: { value: '100.64.0.0/10' } });
    fireEvent.click(screen.getByLabelText('n1'));
    fireEvent.click(screen.getByLabelText('Let the router reach the reverse proxy (80/443)'));
    fireEvent.click(screen.getByText('Add port'));
    fireEvent.change(screen.getByLabelText('Port'), { target: { value: '2222' } });
    fireEvent.change(screen.getByLabelText('Target port (blank = same)'), { target: { value: '22' } });
    fireEvent.click(screen.getByText('Add'));
    expect(latest.networks.tun.container).toEqual({
      stack: 'netbird', service: 'router', hosts: ['n1'],
      open_ports: [{ port: 2222, protocol: 'tcp', target_port: 22 }], proxy: true,
    });
    expect(latest.networks.tun.subnet).toBe('100.64.0.0/10');
  });

  it('offers the DNS shortcut on the links of a container network whose router reaches the proxy', () => {
    const container = (proxy: boolean) => ({
      networks: {
        ...base.networks,
        vpn: { type: 'private', subnet: '10.8.0.0/24', domain: null, managed: true },
        ctn: {
          type: 'container', subnet: '100.64.0.0/10', domain: null, access: ['lan', 'vpn'],
          container: { stack: 'netbird', service: 'router', hosts: [], open_ports: [], proxy },
        },
      },
      nodes: base.nodes,
      cluster: base.cluster,
    }) as unknown as ClusterConfig;
    const openLink = (to: string) => fireEvent.click(screen.getByTestId(`edge-ctn-${to}`));
    const shortcut = () => screen.queryByRole('switch', { name: 'DNS shortcut' });

    const { unmount } = render(<Harness initial={container(false)} />);
    openLink('lan');
    expect(shortcut()).toBeNull();
    unmount();

    const second = render(<Harness initial={container(true)} />);
    openLink('vpn');
    expect(shortcut()).toBeNull();
    second.unmount();

    render(<Harness initial={container(true)} />);
    openLink('lan');
    fireEvent.click(shortcut()!);
    expect(latest.networks.ctn.shortcut).toEqual({ lan: false });
  });

  it('parses service names from a stack spec', () => {
    expect(serviceNamesOf('services:\n  a: {}\n  b: {}\n')).toEqual(['a', 'b']);
    expect(serviceNamesOf('::: bad')).toBeNull();
  });
});
