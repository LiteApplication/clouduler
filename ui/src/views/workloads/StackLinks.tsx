import { useState } from 'react';
import type { StackLink } from '../../lib/stackMeta';

/** Links beyond this many fold behind a "+N more" toggle on cards. Most stacks have one or two. */
const CARD_LIMIT = 3;

/**
 * A stack's `x-clouduler.links`, opened in a new tab. Sits beside a card, not inside it, since a card is a button.
 * `attached` renders a footer strip that joins the card above it and folds long lists.
 */
export function StackLinks({ links, attached = false }: { links: StackLink[]; attached?: boolean }) {
  const [open, setOpen] = useState(false);
  if (links.length === 0) return null;
  const fold = attached && links.length > CARD_LIMIT;
  const shown = fold && !open ? links.slice(0, CARD_LIMIT) : links;
  return (
    <div className={attached ? 'wl-links wl-links--attached' : 'wl-links'}>
      <ul className="wl-links__list" aria-label="Links">
        {shown.map((l, i) => (
          <li key={i}>
            <a className="wl-link" href={l.url} target="_blank" rel="noopener noreferrer" title={l.url}>
              {l.name || l.url}
              <span aria-hidden="true"> ↗</span>
            </a>
          </li>
        ))}
      </ul>
      {fold && (
        <button type="button" className="wl-links__more" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? 'Show less' : `+${links.length - CARD_LIMIT} more`}
        </button>
      )}
    </div>
  );
}
