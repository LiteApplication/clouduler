import type { StackLink } from '../../lib/stackMeta';

/** A stack's `x-clouduler.links`, opened in a new tab. Sits beside a card, not inside it, since a card is a button. */
export function StackLinks({ links }: { links: StackLink[] }) {
  if (links.length === 0) return null;
  return (
    <ul className="wl-links" aria-label="Links">
      {links.map((l, i) => (
        <li key={i}>
          <a href={l.url} target="_blank" rel="noopener noreferrer">
            {l.name}
          </a>
        </li>
      ))}
    </ul>
  );
}
