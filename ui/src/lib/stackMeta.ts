// How a stack presents itself in the UI: `x-clouduler.pretty_name`, `icon` and
// `links`. Reading and rewriting go through the yaml Document so everything
// else in the spec, comments included, is left as typed.

import { isMap, isSeq, parseDocument, type Document } from 'yaml';

/** Configs with this name prefix are served at `/api/served/<file>`. */
export const SERVED_PREFIX = '_clouduler_serve_';
export const SERVED_URL_PREFIX = '/api/served/';

export interface StackLink {
  name: string;
  url: string;
}

export interface StackMeta {
  prettyName: string;
  icon: string;
  links: StackLink[];
}

export const emptyMeta: StackMeta = { prettyName: '', icon: '', links: [] };

const KEYS = ['pretty_name', 'icon', 'links'] as const;

/** Missing or malformed values read as empty: the server's validation is what reports them. */
export function readStackMeta(spec: string): StackMeta {
  const json = parseDocument(spec).toJS({ maxAliasCount: 100 }) as unknown;
  const ext = isRecord(json) ? json['x-clouduler'] : undefined;
  if (!isRecord(ext)) return emptyMeta;
  const links = Array.isArray(ext.links)
    ? ext.links.filter(isRecord).map((l) => ({ name: str(l.name), url: str(l.url) }))
    : [];
  return { prettyName: str(ext.pretty_name), icon: str(ext.icon), links };
}

/** Rewrites only the three presentation keys; null when the spec is not parseable yaml. */
export function applyStackMeta(spec: string, meta: StackMeta): string | null {
  const doc: Document = parseDocument(spec);
  if (doc.errors.length > 0) return null;
  if (doc.contents != null && !isMap(doc.contents)) return null;

  const base = ['x-clouduler'];
  const set = (key: (typeof KEYS)[number], value: unknown, empty: boolean) => {
    if (empty) doc.deleteIn([...base, key]);
    else doc.setIn([...base, key], value);
  };
  set('pretty_name', meta.prettyName, meta.prettyName === '');
  set('icon', meta.icon, meta.icon === '');
  if (meta.links.length === 0) {
    doc.deleteIn([...base, 'links']);
  } else {
    const current = doc.getIn([...base, 'links']);
    const seq = isSeq(current) ? current : null;
    if (seq && seq.items.length === meta.links.length) {
      // Edit in place so a link's own comments survive.
      meta.links.forEach((l, i) => {
        doc.setIn([...base, 'links', i, 'name'], l.name);
        doc.setIn([...base, 'links', i, 'url'], l.url);
      });
    } else {
      doc.setIn([...base, 'links'], doc.createNode(meta.links.map((l) => ({ name: l.name, url: l.url }))));
    }
  }
  // Do not leave a bare `x-clouduler:` behind once the last key is gone.
  const ext = doc.getIn(base, true);
  if (isMap(ext) && ext.items.length === 0) doc.deleteIn(base);
  return doc.toString();
}

/** Names of the configs that are served, without the prefix. */
export function servedFiles(configNames: string[]): string[] {
  return configNames
    .filter((n) => n.startsWith(SERVED_PREFIX) && n.length > SERVED_PREFIX.length)
    .map((n) => n.slice(SERVED_PREFIX.length))
    .sort();
}

/** The file part of the served config an upload of `name` becomes, or null when nothing usable is left. */
export function servedFileName(name: string): string | null {
  const cleaned = name.trim().replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '');
  return cleaned && SERVED_PREFIX.length + cleaned.length <= 253 ? cleaned : null;
}

/** Icon values to suggest: the served files as the URL they are served at. */
export function iconSuggestions(configNames: string[]): string[] {
  return servedFiles(configNames).map((f) => SERVED_URL_PREFIX + f);
}

/** Only `http(s)` and same-origin paths are rendered as links or images. */
export function isSafeUrl(url: string): boolean {
  return /^https?:\/\/\S+$/.test(url) || (url.startsWith('/') && !url.startsWith('//'));
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function str(v: unknown): string {
  return typeof v === 'string' ? v : '';
}
