import type { LoginBypass, NetworkConfig } from '../../../api/types';
import { BottomSheet, Button } from '../../../ds';
import { CheckboxField } from '../../../components/FormFields';
import { bypassChoices, loginBypass, shortcutApplies, shortcutOn } from '../networkAccess';

/** The settings of one link of the network graph: `to` listed in
 *  `networks[from].access`. */
export function LinkSheet({
  link,
  networks,
  onShortcut,
  onBypass,
  onDelete,
  onClose,
}: {
  link: [from: string, to: string] | null;
  networks: Record<string, NetworkConfig>;
  onShortcut: (from: string, to: string, on: boolean) => void;
  onBypass: (from: string, to: string, value: LoginBypass) => void;
  onDelete: (from: string, to: string) => void;
  onClose: () => void;
}) {
  const [from, to] = link ?? ['', ''];
  const net = link ? networks[from] : undefined;
  const choices = net ? bypassChoices(net) : { containers: false, others: false };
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
          {net && choices.containers && (
            <CheckboxField
              id={`link-${from}-${to}-bypass-containers`}
              label="Containers skip login"
              help={`Containers of stacks on ${from} reach routes on ${to} that use the authenticated middleware without logging in. A route with allow_internal: false asks them anyway.`}
              value={loginBypass(net, to).containers}
              onChange={(containers) => onBypass(from, to, { ...loginBypass(net, to), containers })}
              configKey={`networks.${from}.login_bypass`}
            />
          )}
          {net && choices.others && (
            <CheckboxField
              id={`link-${from}-${to}-bypass-others`}
              label="Other requests skip login"
              help={`Anything else calling from an address on ${from} reaches those routes without logging in, whoever is behind it. A route with allow_internal: false asks them anyway.`}
              value={loginBypass(net, to).others}
              onChange={(others) => onBypass(from, to, { ...loginBypass(net, to), others })}
              configKey={`networks.${from}.login_bypass`}
            />
          )}
        </>
      )}
    </BottomSheet>
  );
}
