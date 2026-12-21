import { TextField } from '../../../components/FormFields';
import type { SectionProps } from './types';

export function ClusterSection({ draft, setDraft, disabled }: SectionProps) {
  return (
    <div className="card">
      <TextField
        id="cluster-name"
        label="Cluster name"
        value={draft.cluster.name}
        onChange={(name) => setDraft({ ...draft, cluster: { ...draft.cluster, name } })}
        configKey="cluster.name"
        disabled={disabled}
      />
    </div>
  );
}
