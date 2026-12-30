import type { NetworkConfig } from '../../../api/types';
import { BottomSheet, Button } from '../../../ds';
import { CheckboxField } from '../../../components/FormFields';
import { shortcutApplies, shortcutOn } from '../networkAccess';

/** The settings of one link of the network graph: `to` listed in
 *  `networks[from].access`. */
export function LinkSheet({
  link,
  networks,
  onShortcut,
  onDelete,
  onClose,
}: {
  link: [from: string, to: string] | null;
  networks: Record<string, NetworkConfig>;
  onShortcut: (from: string, to: string, on: boolean) => void;
  onDelete: (from: string, to: string) => void;
  onClose: () => void;
}) {
  const [from, to] = link ?? ['', ''];
  return (
    <BottomSheet
      open={link !== null}
      title={link ? `Link ${from} → ${to}` : 'Link'}
      onClose={onClose}
      footer={
        <Button
          variant="danger"
          onClick={() => {
            onDelete(from, to);
            onClose();
          }}
        >
          Delete link
        </Button>
      }
    >
      {link && (
        <>
          <p className="field-hint">
            Clients on {from} may reach {to}.
          </p>
          {shortcutApplies(networks, from, to) ? (
            <CheckboxField
              id={`link-${from}-${to}-shortcut`}
              label="DNS shortcut"
              help={`On: the cluster DNS answers clients on ${from} with a node address they can reach directly for routes on ${to}. Off: with the route's own address.`}
              value={shortcutOn(networks, from, to)}
              onChange={(on) => onShortcut(from, to, on)}
              configKey={`networks.${from}.shortcut`}
            />
          ) : (
            <p className="field-hint">The DNS shortcut setting has no effect on this link.</p>
          )}
        </>
      )}
    </BottomSheet>
  );
}
