import { AdvancedSettings } from '../../../components/AdvancedSettings';
import type { ClusterConfig } from '../../../api/types';
import { CheckboxField, DurationField, TextField } from '../../../components/FormFields';
import type { SectionProps } from './types';

const DEFAULT_TERRAFORM: NonNullable<ClusterConfig['terraform']> = {
  image: 'ghcr.io/opentofu/opentofu:1.10',
  timeout: '10m',
  init_network: 'bridge',
};

export function TerraformSection({ draft, setDraft, disabled }: SectionProps) {
  const t = draft.terraform ?? null;
  const set = (patch: Partial<NonNullable<ClusterConfig['terraform']>>) =>
    setDraft({ ...draft, terraform: t ? { ...t, ...patch } : { ...DEFAULT_TERRAFORM, ...patch } });

  return (
    <div className="card">
      <CheckboxField
        id="terraform-enabled"
        label="Run OpenTofu modules"
        value={t != null}
        onChange={(enabled) => setDraft({ ...draft, terraform: enabled ? { ...DEFAULT_TERRAFORM } : null })}
        configKey="terraform"
        disabled={disabled}
      />
      {t && (
        <AdvancedSettings>
          <TextField
            id="terraform-image"
            label="OpenTofu image"
            value={t.image}
            onChange={(image) => set({ image })}
            configKey="terraform.image"
            disabled={disabled}
          />
          <DurationField
            id="terraform-timeout"
            label="Run timeout"
            value={t.timeout}
            onChange={(timeout) => set({ timeout })}
            hint="e.g. 10m"
            configKey="terraform.timeout"
            disabled={disabled}
          />
          <TextField
            id="terraform-init-network"
            label="Init network"
            value={t.init_network}
            onChange={(init_network) => set({ init_network })}
            configKey="terraform.init_network"
            disabled={disabled}
          />
        </AdvancedSettings>
      )}
    </div>
  );
}
