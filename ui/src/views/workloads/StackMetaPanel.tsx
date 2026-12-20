// Edits how a stack presents itself (name, icon, links) in the deploy page.
// It holds no state of its own: every keystroke rewrites the matching keys of
// the spec, and every change made in the spec editor shows up here.

import { useMemo, useRef, useState } from 'react';
import { api, ApiError } from '../../api/client';
import { Banner, Button, Icon, Panel, useToast } from '../../ds';
import { applyStackMeta, iconSuggestions, readStackMeta, servedFileName, SERVED_PREFIX, SERVED_URL_PREFIX, type StackMeta } from '../../lib/stackMeta';

export function StackMetaPanel({ spec, onChange, configNames }: { spec: string; onChange: (spec: string) => void; configNames: string[] }) {
  const meta = useMemo(() => readStackMeta(spec), [spec]);
  const suggestions = useMemo(() => iconSuggestions(configNames), [configNames]);
  const toast = useToast();
  const fileInput = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const broken = spec.trim() !== '' && applyStackMeta(spec, meta) === null;

  const update = (patch: Partial<StackMeta>) => {
    const next = applyStackMeta(spec, { ...meta, ...patch });
    if (next !== null) onChange(next);
  };
  // Stores the image as the served config `_clouduler_serve_<file>` right away (it is
  // a cluster write of its own, not part of the deploy) and points the icon at it.
  const upload = async (file: File) => {
    setUploadError(null);
    const served = servedFileName(file.name);
    if (!served) {
      setUploadError(`"${file.name}" cannot be used as a file name.`);
      return;
    }
    setUploading(true);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      let binary = '';
      for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      const replaced = configNames.includes(SERVED_PREFIX + served);
      await api.putConfig(SERVED_PREFIX + served, btoa(binary));
      update({ icon: SERVED_URL_PREFIX + served });
      toast(replaced ? `Replaced ${served}` : `Uploaded ${served}`);
    } catch (e) {
      setUploadError(e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e));
    } finally {
      setUploading(false);
    }
  };
  const setLink = (i: number, patch: Partial<StackMeta['links'][number]>) =>
    update({ links: meta.links.map((l, j) => (j === i ? { ...l, ...patch } : l)) });

  return (
    <Panel title="Appearance">
      <p className="sub">
        Shown on the stack list and the stack page. Edits here rewrite the <code>x-clouduler</code> block of the spec below as you type.
      </p>
      {broken && (
        <Banner tone="warn" title="The spec is not valid YAML yet">
          Fix it in the editor to edit these fields.
        </Banner>
      )}
      <div className="wl-meta">
        <div className="cl-field">
          <label className="cl-label" htmlFor="meta-pretty-name">
            Pretty name
          </label>
          <input id="meta-pretty-name" className="cl-input" autoComplete="off" disabled={broken} value={meta.prettyName} placeholder="Shown instead of the stack name" onChange={(e) => update({ prettyName: e.target.value })} />
        </div>
        <div className="cl-field">
          <label className="cl-label" htmlFor="meta-icon">
            Icon URL
          </label>
          <div className="wl-meta__icon">
            <input
              id="meta-icon"
              className="cl-input cl-input--mono"
              autoComplete="off"
              list="meta-icon-options"
              disabled={broken}
              value={meta.icon}
              placeholder="https://… or /api/served/logo.svg"
              onChange={(e) => update({ icon: e.target.value })}
            />
            <datalist id="meta-icon-options">
              {suggestions.map((s) => (
                <option key={s} value={s} label={s.replace('/api/served/', '_clouduler_serve_')} />
              ))}
            </datalist>
            {meta.icon && <img className="wl-meta__preview" src={meta.icon} alt="" onError={(e) => (e.currentTarget.style.visibility = 'hidden')} onLoad={(e) => (e.currentTarget.style.visibility = 'visible')} />}
          </div>
          <div>
            <input ref={fileInput} type="file" accept="image/*" hidden aria-label="Upload an icon" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) void upload(f); }} />
            <Button icon="upload" loading={uploading} disabled={broken} onClick={() => fileInput.current?.click()}>
              Upload an icon
            </Button>
          </div>
          {uploadError && <div className="cl-hint cl-hint--error">{uploadError}</div>}
          <div className="cl-hint">
            Upload an image, or start typing <code>/api/served/</code> or <code>_clouduler_serve_</code> to pick a config served by clouduler. A config named <code>_clouduler_serve_NAME</code> is served at <code>/api/served/NAME</code>.
          </div>
        </div>
      </div>
      <div className="sec">
        <strong>Links</strong>
        {meta.links.map((l, i) => (
          <div className="wl-meta__link" key={i}>
            <input className="cl-input" aria-label={`Link ${i + 1} name`} autoComplete="off" disabled={broken} value={l.name} placeholder="Name" onChange={(e) => setLink(i, { name: e.target.value })} />
            <input className="cl-input cl-input--mono" aria-label={`Link ${i + 1} URL`} autoComplete="off" disabled={broken} value={l.url} placeholder="https://…" onChange={(e) => setLink(i, { url: e.target.value })} />
            <Button variant="ghost" aria-label={`Remove link ${i + 1}`} disabled={broken} onClick={() => update({ links: meta.links.filter((_, j) => j !== i) })}>
              <Icon name="x" size={16} />
            </Button>
          </div>
        ))}
        <div>
          <Button icon="plus" disabled={broken} onClick={() => update({ links: [...meta.links, { name: '', url: '' }] })}>
            Add link
          </Button>
        </div>
      </div>
    </Panel>
  );
}
