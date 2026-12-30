// A release's message, open by default. Plain preformatted text, never parsed as html or markdown.

export function ReleaseNotes({ tag, notes }: { tag: string; notes?: string }) {
  if (!notes) return null;
  return (
    <details open>
      <summary className="cl-sm">{tag} notes</summary>
      <pre className="cl-sm" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', maxHeight: 240, overflowY: 'auto', margin: 0 }}>{notes}</pre>
    </details>
  );
}
