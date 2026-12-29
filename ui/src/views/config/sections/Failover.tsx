import { AdvancedSettings } from '../../../components/AdvancedSettings';
import type { ClusterConfig } from '../../../api/types';
import { Icon } from '../../../components/Icon';
import { CheckboxField, DurationField } from '../../../components/FormFields';
import { fenceMarginWarning } from '../../../lib/validate';
import type { SectionProps } from './types';

export function FailoverSection({ draft, setDraft, disabled }: SectionProps) {
  const f = draft.failover;
  const set = (patch: Partial<ClusterConfig['failover']>) => setDraft({ ...draft, failover: { ...f, ...patch } });
  const marginWarning = fenceMarginWarning(f);
  return (
    <div className="card card--grid">
      <DurationField
        id="fo-node"
        label="Declare a node lost after"
        value={f.node_timeout}
        onChange={(node_timeout) => set({ node_timeout })}
        hint="e.g. 30s"
        configKey="failover.node_timeout"
        disabled={disabled}
      />
      <DurationField
        id="fo-fence"
        label="Stop containers without quorum after"
        value={f.fence_timeout}
        onChange={(fence_timeout) => set({ fence_timeout })}
        disabled={disabled}
        hint="e.g. 15s"
        configKey="failover.fence_timeout"
      />
      <AdvancedSettings>
        <DurationField
          id="fo-probe"
          label="Check nodes every"
          value={f.probe_interval}
          onChange={(probe_interval) => set({ probe_interval })}
          hint="e.g. 5s"
          configKey="failover.probe_interval"
          disabled={disabled}
        />
        <DurationField
          id="fo-grace"
          label="Container stop grace period"
          value={f.stop_grace}
          onChange={(stop_grace) => set({ stop_grace })}
          hint="e.g. 30s"
          configKey="failover.stop_grace"
          disabled={disabled}
        />
        <DurationField
          id="fo-push"
          label="Shutdown volume push time limit"
          value={f.shutdown_push_timeout}
          onChange={(shutdown_push_timeout) => set({ shutdown_push_timeout })}
          configKey="failover.shutdown_push_timeout"
          disabled={disabled}
        />
        <CheckboxField
          id="fo-crash-move"
          label="Move containers that keep crashing to another node"
          value={f.move_crash_looping}
          onChange={(move_crash_looping) => set({ move_crash_looping })}
          configKey="failover.move_crash_looping"
          hint="Can work around an image built for the wrong architecture, but does not solve it."
          disabled={disabled}
        />
      </AdvancedSettings>
      {marginWarning && (
        <div className="banner banner-warn" role="alert">
          <Icon name="alert-circle" /> {marginWarning}
        </div>
      )}
    </div>
  );
}
