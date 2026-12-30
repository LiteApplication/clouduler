// Pure helpers for the network access graph: which networks may have an
// outgoing edge, which may be a target, and the implicit public edges.

import type { LoginBypass, NetworkConfig, NetworkKind } from '../../api/types';

type Networks = Record<string, NetworkConfig>;

/** Only these kinds carry an `access` list (the source side of an edge). */
export function canHaveAccess(kind: NetworkKind): boolean {
  return kind === 'private' || kind === 'container';
}

/** Kinds an edge may point at. */
export function isAccessTarget(kind: NetworkKind): boolean {
  return kind === 'private' || kind === 'public' || kind === 'container';
}

export function validTargets(networks: Networks, from: string): string[] {
  return Object.entries(networks)
    .filter(([n, c]) => n !== from && isAccessTarget(c.type))
    .map(([n]) => n)
    .sort();
}

/** Explicit edges [from, to]: `to` is listed in `networks[from].access`. */
export function explicitEdges(networks: Networks): [string, string][] {
  const out: [string, string][] = [];
  for (const [from, net] of Object.entries(networks)) {
    if (!canHaveAccess(net.type)) continue;
    for (const to of net.access ?? []) if (to !== from && to in networks) out.push([from, to]);
  }
  return out;
}

/** Public networks every other source network reaches without listing them. */
export function implicitPublicEdges(networks: Networks): [string, string][] {
  const explicit = new Set(explicitEdges(networks).map(([a, b]) => `${a}\0${b}`));
  const out: [string, string][] = [];
  for (const [from, net] of Object.entries(networks)) {
    if (!canHaveAccess(net.type)) continue;
    for (const [to, t] of Object.entries(networks)) {
      if (to !== from && t.type === 'public' && !explicit.has(`${from}\0${to}`)) out.push([from, to]);
    }
  }
  return out;
}

/** Whether `net` has client DNS clients, and so a per-target `shortcut` map. A
 *  container network only has them when its router may reach the proxy. */
export function canHaveShortcut(net: NetworkConfig): boolean {
  if (net.type === 'container') return net.container?.proxy === true;
  return net.type === 'private';
}

/** Whether the setting can change what clients on `from` are answered for
 *  routes on `to`. A container network's clients never get the shortcut towards
 *  a managed network, and it cannot be turned off towards a container one. */
export function shortcutApplies(networks: Networks, from: string, to: string): boolean {
  const net = networks[from];
  if (!net || !canHaveShortcut(net)) return false;
  const target = networks[to];
  return net.type !== 'container' || (target?.type !== 'container' && target?.managed !== true);
}

/** Whether clients on `from` get the shortcut answer towards routes on `to` (default true). */
export function shortcutOn(networks: Networks, from: string, to: string): boolean {
  if (!shortcutApplies(networks, from, to)) return true;
  return networks[from].shortcut?.[to] !== false;
}

/** The `shortcut` map after setting one link; `undefined` when it ends up empty. */
export function withShortcut(net: NetworkConfig, to: string, on: boolean): Record<string, boolean> | undefined {
  const next = { ...(net.shortcut ?? {}) };
  if (on) delete next[to];
  else next[to] = false;
  return Object.keys(next).length > 0 ? next : undefined;
}

/** Whether links from `net` have containers that can be made to log in, and
 *  other clients that can be let through without. A managed network's addresses
 *  are reachable from outside, so they vouch for nobody. */
export function bypassChoices(net: NetworkConfig): { containers: boolean; others: boolean } {
  const lan = net.type === 'private' && !net.managed;
  return { containers: lan, others: lan || (net.type === 'container' && net.container?.proxy === true) };
}

/** Who skips the login on the link to `to` (containers only, unless set). */
export function loginBypass(net: NetworkConfig, to: string): LoginBypass {
  return net.login_bypass?.[to] ?? { containers: true, others: false };
}

/** The `login_bypass` map after setting one link; `undefined` when it ends up empty. */
export function withLoginBypass(net: NetworkConfig, to: string, value: LoginBypass): Record<string, LoginBypass> | undefined {
  const next = { ...(net.login_bypass ?? {}) };
  if (value.containers && !value.others) delete next[to];
  else next[to] = value;
  return Object.keys(next).length > 0 ? next : undefined;
}

export function reachedBy(networks: Networks, name: string): string[] {
  return explicitEdges(networks).filter(([, b]) => b === name).map(([a]) => a).sort();
}

/** Everything `name` can reach: its explicit list plus implicit public networks. */
export function canReach(networks: Networks, name: string): { explicit: string[]; implicit: string[]; unrestricted: boolean } {
  const net = networks[name];
  if (!net || !canHaveAccess(net.type)) return { explicit: [], implicit: [], unrestricted: false };
  const explicit = explicitEdges(networks).filter(([a]) => a === name).map(([, b]) => b).sort();
  const implicit = implicitPublicEdges(networks).filter(([a]) => a === name).map(([, b]) => b).sort();
  return { explicit, implicit, unrestricted: net.access == null };
}
