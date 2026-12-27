import { AdvancedSettings } from '../../../components/AdvancedSettings';
import { Icon } from '../../../components/Icon';
import { CheckboxField, PortField, SelectField, TextField } from '../../../components/FormFields';
import { managedPortalError } from '../../../lib/managedNetwork';
import type { SectionProps } from './types';

export function WebSection({ draft, setDraft, disabled }: SectionProps) {
  return (
    <div className="card">
      <TextField
        id="web-address"
        label="Dashboard address"
        value={draft.web.address}
        onChange={(address) => setDraft({ ...draft, web: { ...draft.web, address } })}
        hint="Bare label or full hostname."
        configKey="web.address"
        disabled={disabled}
      />
      <SelectField
        id="web-network"
        label="Address network"
        value={draft.web.network}
        onChange={(network) => setDraft({ ...draft, web: { ...draft.web, network } })}
        options={Object.keys(draft.networks).map((n) => ({
          value: n,
          label: n,
        }))}
        configKey="web.network"
        disabled={disabled}
      />
      {managedPortalError(draft, draft.web.network, 'the dashboard') && (
        <span className="field-error" role="alert">
          <Icon name="alert-circle" /> {managedPortalError(draft, draft.web.network, 'the dashboard')}
        </span>
      )}
      <CheckboxField
        id="web-through-proxy"
        label="Also publish through the proxy"
        value={draft.web.through_proxy}
        onChange={(through_proxy) => setDraft({ ...draft, web: { ...draft.web, through_proxy } })}
        configKey="web.through_proxy"
        disabled={disabled || !draft.proxy.enabled}
      />
      <AdvancedSettings>
        <PortField
          id="web-port"
          label="Direct HTTPS port"
          value={draft.web.port}
          onChange={(port) => setDraft({ ...draft, web: { ...draft.web, port } })}
          configKey="web.port"
          disabled={disabled}
        />
        {draft.web.through_proxy && (
          <PortField
            id="web-backend-port"
            label="Proxy backend port"
            value={draft.web.backend_port}
            onChange={(backend_port) => setDraft({ ...draft, web: { ...draft.web, backend_port } })}
            configKey="web.backend_port"
            disabled={disabled}
          />
        )}
      </AdvancedSettings>
    </div>
  );
}
