import { CheckboxField } from '../../../components/FormFields';
import type { SectionProps } from './types';

export function McpSection({ draft, setDraft, disabled }: SectionProps) {
  return (
    <div className="card">
      <CheckboxField
        id="mcp-enabled"
        label="Allow AI clients"
        value={draft.mcp.enabled}
        onChange={(enabled) => setDraft({ ...draft, mcp: { ...draft.mcp, enabled } })}
        configKey="mcp.enabled"
        disabled={disabled}
      />
    </div>
  );
}
