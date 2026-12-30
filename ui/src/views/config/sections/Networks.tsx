import { useState } from 'react';
import { api, ApiError } from '../../../api/client';
import type { ClusterConfig, NetworkConfig, NetworkKind } from '../../../api/types';
import { canServeDns, isLastServed, isServingDns, removeDnsNetwork, renameDnsNetwork, toggleDnsNetwork } from '../dnsServerNetworks';
import { BottomSheet, Tag } from '../../../ds';
import { NetworkGraph } from '../NetworkGraph';
import { canHaveAccess, canHaveShortcut, shortcutApplies, shortcutOn, validTargets, withShortcut } from '../networkAccess';
import { Icon } from '../../../components/Icon';
import { CheckboxField, CidrField, CidrListField, SelectField, TextField } from '../../../components/FormFields';
import { managedNetworkError } from '../../../lib/managedNetwork';
import type { SectionProps } from './types';
import { emptyContainer, MultiPick, ContainerNetworkForm, ManagedOpenPortsEditor } from './NetworkFields';

/** Applies the same key rename the server does, to every place a network
 *  name appears in a `ClusterConfig`, so the draft stays in sync with a
 *  `renameNetwork` call without wiping any other unrelated staged edit. */
export function renameNetworkInDraft(draft: ClusterConfig, oldName: string, newName: string): ClusterConfig {
  const networks = { ...draft.networks };
  const net = networks[oldName];
  delete networks[oldName];
  networks[newName] = net;

  const nodes = Object.fromEntries(
    Object.entries(draft.nodes).map(([nodeName, node]) => {
      if (!(oldName in node.network)) return [nodeName, node];
      const network = { ...node.network };
      const addr = network[oldName];
      delete network[oldName];
      network[newName] = addr;
      return [nodeName, { ...node, network }];
    }),
  );

  for (const [n, c] of Object.entries(networks)) {
    if (c.access?.includes(oldName)) {
      networks[n] = { ...c, access: c.access.map((a) => (a === oldName ? newName : a)) };
    }
  }

  for (const [n, c] of Object.entries(networks)) {
    if (c.shortcut && oldName in c.shortcut) {
      const { [oldName]: v, ...rest } = c.shortcut;
      networks[n] = { ...c, shortcut: { ...rest, [newName]: v } };
    }
  }

  const dns = draft.proxy?.dns_server;
  const proxy =
    dns && dns.networks.includes(oldName)
      ? { ...draft.proxy, dns_server: { ...dns, networks: renameDnsNetwork(dns.networks, oldName, newName) } }
      : draft.proxy;

  return {
    ...draft,
    cluster: draft.cluster.network === oldName ? { ...draft.cluster, network: newName } : draft.cluster,
    networks,
    nodes,
    proxy,
    web: draft.web.network === oldName ? { ...draft.web, network: newName } : draft.web,
  };
}

export function NetworksSection({ draft, setDraft, disabled, original }: SectionProps) {
  const [selected, setSelected] = useState<string | null>(null);

  const addNetwork = () => {
    let name = 'network';
    let i = 1;
    while (draft.networks[name]) name = `network${i++}`;
    setDraft({
      ...draft,
      networks: {
        ...draft.networks,
        [name]: { type: 'private', subnet: null, domain: null },
      },
    });
    setSelected(name);
  };

  const setAccess = (from: string, access: string[] | undefined) => {
    const next = { ...draft.networks[from] };
    if (access === undefined) delete next.access;
    else next.access = access;
    setDraft({ ...draft, networks: { ...draft.networks, [from]: next } });
  };

  const setShortcut = (from: string, to: string, on: boolean) => {
    const next = { ...draft.networks[from] };
    const sc = withShortcut(next, to, on);
    if (sc) next.shortcut = sc;
    else delete next.shortcut;
    setDraft({ ...draft, networks: { ...draft.networks, [from]: next } });
  };

  const sheetName = selected && selected in draft.networks ? selected : null;
  const sheetNet = sheetName ? draft.networks[sheetName] : null;

  const clusterNetwork = draft.cluster.network;
  const clusterCandidates = Object.entries(draft.networks)
    .filter(([, n]) => n.type === 'private' && !n.managed)
    .map(([name]) => name);

  return (
    <>
      <SelectField
        id="cluster-network"
        label="Cluster network"
        help="The network that carries cluster traffic: raft, drive sync and the container overlay. Every node needs an address on it. Switching is refused while a node is unreachable, or if the nodes cannot all reach each other on the new network."
        configKey="cluster.network"
        value={clusterNetwork}
        onChange={(network) => setDraft({ ...draft, cluster: { ...draft.cluster, network } })}
        options={[
          // A missing or ineligible choice stays visible instead of the select
          // silently showing another network.
          ...(clusterCandidates.includes(clusterNetwork)
            ? []
            : [{ value: clusterNetwork, label: clusterNetwork || '(choose a network)' }]),
          ...clusterCandidates.map((name) => ({ value: name, label: name })),
        ]}
        disabled={disabled}
      />
      <NetworkGraph
        clusterNetwork={clusterNetwork}
        networks={draft.networks}
        editable={!disabled}
        onOpen={setSelected}
        onAddEdge={(from, to) => setAccess(from, [...(draft.networks[from].access ?? []), to].sort())}
        onRemoveEdge={(from, to) => setAccess(from, (draft.networks[from].access ?? []).filter((x) => x !== to))}
      />
      {!disabled && (
        <button onClick={addNetwork}>
          <Icon name="plus" /> Add network
        </button>
      )}
      <BottomSheet open={sheetName !== null} title={sheetName ? `${sheetName} network` : 'Network'} onClose={() => setSelected(null)}>
        {sheetName && sheetNet && (
          <>
            <NetworkForm
              key={sheetName}
              name={sheetName}
              net={sheetNet}
              draft={draft}
              setDraft={setDraft}
              disabled={disabled}
              original={original}
              onRenamed={setSelected}
              onRemoved={() => setSelected(null)}
            />
            {canHaveAccess(sheetNet.type) && (
              <div className="net-access">
                <MultiPick
                  label="Can reach"
                  help={
                    sheetNet.type === 'container'
                      ? 'Networks the router side may reach. Containers of stacks on these networks can also reach the routed ranges through the router.'
                      : undefined
                  }
                  configKey={`networks.${sheetName}.access`}
                  options={validTargets(draft.networks, sheetName)}
                  selected={sheetNet.access ?? []}
                  onChange={(access) => setAccess(sheetName, access)}
                  disabled={disabled}
                  empty="No other private, public or container network."
                />
                <p className="field-hint">
                  Public networks are always reachable, listed or not.{' '}
                  {sheetNet.managed === true && 'This is the source side: it decides what this managed network\'s containers may reach, not who may reach them (that is each client network\'s own list). '}
                  {sheetNet.access == null
                    ? 'Unrestricted: no host firewall applies to this network. Ticking a network turns the firewall on.'
                    : sheetNet.access.length === 0
                      ? 'Enforced: this network reaches nothing but itself and public networks.'
                      : 'Enforced: only the networks above (and public ones) are reachable.'}
                </p>
                {!disabled && sheetNet.access != null && (
                  <button onClick={() => setAccess(sheetName, undefined)}>Unrestricted host firewall</button>
                )}
              </div>
            )}
            {canHaveShortcut(sheetNet) && (
              <div className="net-access">
                <h4>DNS shortcut per target</h4>
                {validTargets(draft.networks, sheetName)
                  .filter((t) => draft.networks[t].type !== 'container' && shortcutApplies(draft.networks, sheetName, t))
                  .map((t) => (
                    <CheckboxField
                      key={t}
                      id={`net-${sheetName}-shortcut-${t}`}
                      label={`Shortcut to ${t}`}
                      help={
                        sheetNet.type === 'container'
                          ? `On: the cluster DNS answers the router side with a node address for routes on ${t}, so it reaches the proxy directly. Off: with the route's own address.`
                          : undefined
                      }
                      value={shortcutOn(draft.networks, sheetName, t)}
                      onChange={(v) => setShortcut(sheetName, t, v)}
                      configKey={`networks.${sheetName}.shortcut`}
                      disabled={disabled}
                    />
                  ))}
              </div>
            )}
          </>
        )}
      </BottomSheet>
    </>
  );
}

/** One network's settings: rename, type, address range, DNS, kind-specific options, remove. */
function NetworkForm({
  name,
  net,
  draft,
  setDraft,
  disabled,
  original,
  onRenamed,
  onRemoved,
}: {
  name: string;
  net: NetworkConfig;
  draft: ClusterConfig;
  setDraft: (d: ClusterConfig) => void;
  disabled: boolean;
  original: ClusterConfig;
  onRenamed: (name: string) => void;
  onRemoved: () => void;
}) {
  const [renaming, setRenaming] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [renameError, setRenameError] = useState<string | null>(null);
  const [renameBusy, setRenameBusy] = useState(false);

  const isCluster = draft.cluster.network === name;

  const updateNetwork = (n: string, patch: Partial<NetworkConfig>) => {
    setDraft({
      ...draft,
      networks: {
        ...draft.networks,
        [n]: { ...draft.networks[n], ...patch },
      },
    });
  };

  const removeNetwork = (n: string) => {
    const next = { ...draft.networks };
    delete next[n];
    const dns = draft.proxy?.dns_server;
    const proxy =
      dns && dns.networks.includes(n)
        ? { ...draft.proxy, dns_server: { ...dns, networks: removeDnsNetwork(dns.networks, n) } }
        : draft.proxy;
    setDraft({ ...draft, networks: next, proxy });
    onRemoved();
  };

  const startRename = (n: string) => {
    setRenaming(n);
    setRenameValue(n);
    setRenameError(null);
  };

  const finishRename = (oldName: string, newName: string) => {
    setDraft(renameNetworkInDraft(draft, oldName, newName));
    setRenaming(null);
    onRenamed(newName);
  };

  const submitRename = async (oldName: string) => {
    const newName = renameValue.trim();
    if (!newName || newName === oldName) {
      setRenaming(null);
      return;
    }
    if (draft.networks[newName]) {
      setRenameError(`a network named ${newName} already exists`);
      return;
    }
    // A network only "Add network" staged, never applied, exists nowhere the
    // server knows to rename: renaming it is just a local key swap on the
    // draft, the same as `addNetwork` picking the name in the first place.
    if (!(oldName in original.networks)) {
      finishRename(oldName, newName);
      return;
    }
    setRenameBusy(true);
    setRenameError(null);
    try {
      await api.renameNetwork(oldName, newName);
      finishRename(oldName, newName);
    } catch (e) {
      setRenameError(e instanceof ApiError ? e.message : 'rename failed');
    } finally {
      setRenameBusy(false);
    }
  };

  return (
        <div className="net-form">
          <div className="section-head">
            {renaming === name ? (
              <div className="flex-row" style={{ gap: 8 }}>
                <input
                  className="mono"
                  value={renameValue}
                  onChange={(e) => setRenameValue(e.target.value)}
                  disabled={renameBusy}
                  aria-label={`rename network ${name}`}
                />
                <button onClick={() => submitRename(name)} disabled={renameBusy}>
                  <Icon name="check" /> Save
                </button>
                <button onClick={() => setRenaming(null)} disabled={renameBusy}>
                  Cancel
                </button>
              </div>
            ) : (
              <h3 className="flex-row">
                <Icon name="network" /> {name}
                {isCluster && <Tag>cluster</Tag>}
                {!disabled && (
                  <button className="ghost" onClick={() => startRename(name)} aria-label={`rename ${name}`}>
                    <Icon name="edit" />
                  </button>
                )}
              </h3>
            )}
            {!disabled && !isCluster && (
              <button className="danger" onClick={() => removeNetwork(name)}>
                <Icon name="trash" /> Remove
              </button>
            )}
          </div>
          {renaming === name && renameError && (
            <p className="field-error">
              <Icon name="alert-circle" /> {renameError}
            </p>
          )}
          <SelectField
            id={`net-${name}-type`}
            label="Network type"
            help={
              net.type === 'container'
                ? 'A container network sends traffic for its routed ranges through a router container, such as a VPN client.'
                : undefined
            }
            value={net.type}
            onChange={(type) => {
              const kind = type as NetworkKind;
              if (kind === net.type) return;
              const next = { ...draft.networks[name], type: kind };
              if (kind !== 'private') delete next.managed;
              if (kind === 'container') next.container = emptyContainer();
              else delete next.container;
              setDraft({ ...draft, networks: { ...draft.networks, [name]: next } });
            }}
            options={[
              { value: 'private', label: 'Private' },
              { value: 'public', label: 'Public' },
              { value: 'egress', label: 'Egress' },
              { value: 'wireguard', label: 'WireGuard' },
              { value: 'nat', label: 'NAT' },
              { value: 'container', label: 'Container' },
            ]}
            configKey={`networks.${name}.type`}
            hint={isCluster ? 'The cluster network is always private.' : undefined}
            disabled={disabled || (isCluster && net.type === 'private')}
          />
          {net.type === 'container' && (
            <CidrListField
              id={`net-${name}-subnet`}
              label="Routed address ranges"
              help="The IPv4 ranges behind the router. Stacks on this network and the routed hosts send traffic for them through the router. More specific routes still win, and 0.0.0.0/0 makes the router the default route."
              value={[net.subnet, ...(net.subnets ?? [])].filter(Boolean).join(', ')}
              onChange={(text) => {
                const [first, ...rest] = text.split(/[,\s]+/).filter(Boolean);
                updateNetwork(name, { subnet: first ?? null, subnets: rest.length > 0 ? rest : undefined });
              }}
              hint="Comma separated, e.g. 100.64.0.0/10, 192.168.1.100/32"
              configKey={`networks.${name}.subnet`}
              disabled={disabled}
            />
          )}
          {net.type !== 'public' && net.type !== 'wireguard' && net.type !== 'egress' && net.type !== 'nat' && net.type !== 'container' && (
            <CidrField
              id={`net-${name}-subnet`}
              label="Address range"
              value={net.subnet ?? ''}
              onChange={(subnet) => updateNetwork(name, { subnet: subnet || null })}
              hint="e.g. 10.10.0.0/24"
              configKey={`networks.${name}.subnet`}
              disabled={disabled}
            />
          )}
          {net.type === 'private' && (
            <>
              <CheckboxField
                id={`net-${name}-managed`}
                label="Managed (VXLAN)"
                value={net.managed === true}
                onChange={(v) => updateNetwork(name, { managed: v ? true : undefined })}
                configKey={`networks.${name}.managed`}
                hint={isCluster ? 'The cluster network cannot be managed.' : undefined}
                disabled={disabled || (isCluster && !net.managed)}
              />
              {net.managed === true && (() => {
                const err = managedNetworkError(draft, name);
                return err ? (
                  <p className="field-error">
                    <Icon name="alert-circle" /> {err}
                  </p>
                ) : null;
              })()}
              {net.managed === true && (
                <>
                  <CheckboxField
                    id={`net-${name}-proxy`}
                    label="Reverse proxy"
                    value={net.proxy === true}
                    onChange={(v) => updateNetwork(name, { proxy: v ? true : undefined })}
                    configKey={`networks.${name}.proxy`}
                    disabled={disabled}
                  />
                  <ManagedOpenPortsEditor
                    idPrefix={`net-${name}`}
                    ports={net.open_ports ?? []}
                    onChange={(open_ports) => updateNetwork(name, { open_ports: open_ports.length > 0 ? open_ports : undefined })}
                    proxy={net.proxy === true}
                    disabled={disabled}
                  />
                </>
              )}
            </>
          )}
          {net.type !== 'wireguard' && net.type !== 'egress' && net.type !== 'nat' && (
            <TextField
              id={`net-${name}-domain`}
              label={net.type === 'container' ? 'Hostname domain' : 'DNS domain'}
              help={
                net.type === 'container'
                  ? 'Completes short hostnames published on this network: "app" becomes "app.<domain>". Only the cluster DNS answers these names, for the router side, and nothing is sent to a DNS provider. Optional.'
                  : undefined
              }
              value={net.domain ?? ''}
              onChange={(domain) => updateNetwork(name, { domain: domain || null })}
              configKey={`networks.${name}.domain`}
              disabled={disabled}
            />
          )}
          {net.type === 'private' && (
            <CheckboxField
              id={`net-${name}-publish-dns`}
              label="Publish to DNS"
              value={net.publish_dns ?? true}
              onChange={(v) => updateNetwork(name, { publish_dns: v ? undefined : false })}
              configKey={`networks.${name}.publish_dns`}
              disabled={disabled}
            />
          )}
          {canServeDns(net) && (() => {
            const dns = draft.proxy?.dns_server;
            const list = dns?.networks ?? [];
            const off = !draft.proxy?.enabled || !dns?.enabled;
            const noRouter = net.type === 'container' && net.container?.proxy !== true;
            const on = !noRouter && isServingDns(draft.networks, list, name);
            const last = on && isLastServed(draft.networks, list, name);
            const hint = noRouter
              ? 'Needs proxy: true on the router.'
              : off
                ? 'Enable the DNS server under Reverse proxy first.'
                : last
                  ? 'At least one network must stay served.'
                  : undefined;
            return (
              <CheckboxField
                id={`net-${name}-dns-server`}
                label="Serve cluster DNS on this network"
                help={
                  net.type === 'container'
                    ? 'Lets the router and the peers behind it query the cluster DNS server. Needs the router to be allowed to reach the reverse proxy.'
                    : undefined
                }
                value={on}
                onChange={(v) => {
                  const next = toggleDnsNetwork(draft.networks, list, name, v);
                  if (next === null || !dns) return;
                  setDraft({ ...draft, proxy: { ...draft.proxy, dns_server: { ...dns, networks: next } } });
                }}
                hint={hint}
                configKey="proxy.dns_server.networks"
                disabled={disabled || off || noRouter || last}
              />
            );
          })()}
          {net.type === 'container' && (
            <ContainerNetworkForm
              name={name}
              value={net.container ?? emptyContainer()}
              onChange={(container) => updateNetwork(name, { container })}
              draft={draft}
              disabled={disabled}
            />
          )}
        </div>
  );
}
