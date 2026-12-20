import { describe, expect, it } from 'vitest';
import { applyStackMeta, emptyMeta, iconSuggestions, isSafeUrl, readStackMeta, servedFileName } from './stackMeta';

const BASE = 'services:\n  web:\n    image: nginx\n';

describe('stackMeta', () => {
  it('reads nothing from a spec without the keys', () => {
    expect(readStackMeta(BASE)).toEqual(emptyMeta);
    expect(readStackMeta('')).toEqual(emptyMeta);
  });

  it('round-trips the three fields and keeps the rest of the spec', () => {
    const meta = {
      prettyName: 'My Stack',
      icon: '/api/served/logo.svg',
      links: [{ name: 'Docs', url: 'https://example.com' }],
    };
    const out = applyStackMeta('# keep me\n' + BASE, meta)!;
    expect(out).toContain('# keep me');
    expect(out).toContain('image: nginx');
    expect(readStackMeta(out)).toEqual(meta);
  });

  it('works on an empty spec', () => {
    const out = applyStackMeta('', { ...emptyMeta, prettyName: 'X' })!;
    expect(readStackMeta(out).prettyName).toBe('X');
  });

  it('removes the keys, and a now empty x-clouduler, when cleared', () => {
    const withMeta = applyStackMeta(BASE, { prettyName: 'X', icon: 'https://e.com/i.png', links: [{ name: 'a', url: '/b' }] })!;
    expect(applyStackMeta(withMeta, emptyMeta)).toBe(BASE);
  });

  it('leaves other x-clouduler keys alone', () => {
    const spec = BASE + 'x-clouduler:\n  priority: 3\n';
    const out = applyStackMeta(spec, { ...emptyMeta, prettyName: 'X' })!;
    expect(out).toContain('priority: 3');
    expect(applyStackMeta(out, emptyMeta)).toBe(spec);
  });

  it('edits links in place', () => {
    const spec = BASE + 'x-clouduler:\n  links:\n    - name: a # first\n      url: /a\n';
    const out = applyStackMeta(spec, { ...emptyMeta, links: [{ name: 'b', url: '/a' }] })!;
    expect(out).toContain('# first');
    expect(readStackMeta(out).links).toEqual([{ name: 'b', url: '/a' }]);
  });

  it('refuses yaml it cannot parse', () => {
    expect(applyStackMeta('services: [', emptyMeta)).toBeNull();
  });

  it('suggests served files as their url', () => {
    expect(iconSuggestions(['_clouduler_serve_b.png', 'other', '_clouduler_serve_a.svg', '_clouduler_serve_'])).toEqual([
      '/api/served/a.svg',
      '/api/served/b.png',
    ]);
  });

  it('turns an uploaded file name into a served file name', () => {
    expect(servedFileName('My Logo (1).png')).toBe('My_Logo_1_.png');
    expect(servedFileName('.hidden')).toBe('hidden');
    expect(servedFileName('///')).toBe('_');
    expect(servedFileName('')).toBeNull();
  });

  it('only trusts web and same-origin urls', () => {
    expect(isSafeUrl('https://a.b/c')).toBe(true);
    expect(isSafeUrl('/stacks/x')).toBe(true);
    expect(isSafeUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeUrl('//evil.example')).toBe(false);
  });
});
