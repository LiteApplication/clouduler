import { useState } from 'react';
import type { DnsServerConfig } from '../../../api/types';
import { CheckboxField, PortField, TextField } from '../../../components/FormFields';
import type { SectionProps } from './types';

const DEFAULT_DNS_SERVER: DnsServerConfig = {
  enabled: false,
  networks: [],
  port: 53,
  upstream: [],
};

/** Splits a comma or space separated list of resolver addresses. */
export function parseUpstreamList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean);
}

function DnsUpstreamField({
  value,
  onChange,
  disabled,
}: {
  value: string[];
  onChange: (upstream: string[]) => void;
  disabled: boolean;
}) {
  // Local text, so a trailing comma or space survives while typing.
  const [text, setText] = useState(value.join(', '));
  return (
    <TextField
      id="proxy-dns-server-upstream"
      label="DNS server upstream"
      configKey="proxy.dns_server.upstream"
      value={text}
      onChange={(next) => {
        setText(next);
        onChange(parseUpstreamList(next));
      }}
      hint="Comma separated, e.g. 1.1.1.1, 1.0.0.1"
      disabled={disabled}
    />
  );
}

export function DnsServerFields({ draft, setDraft, disabled }: Pick<SectionProps, 'draft' | 'setDraft' | 'disabled'>) {
  const d = draft.proxy.dns_server ?? DEFAULT_DNS_SERVER;
  const set = (patch: Partial<DnsServerConfig>) =>
    setDraft({
      ...draft,
      proxy: { ...draft.proxy, dns_server: { ...d, ...patch } },
    });
  return (
    <>
      <CheckboxField
        id="proxy-dns-server-enabled"
        label="Run a cluster DNS server"
        value={d.enabled}
        onChange={(enabled) => set({ enabled })}
        configKey="proxy.dns_server.enabled"
        disabled={disabled}
      />
      {d.enabled && (
        <>
          <PortField
            id="proxy-dns-server-port"
            label="DNS server port"
            value={d.port}
            onChange={(port) => set({ port })}
            hint="e.g. 53"
            configKey="proxy.dns_server.port"
            disabled={disabled}
          />
          <DnsUpstreamField value={d.upstream ?? []} onChange={(upstream) => set({ upstream })} disabled={disabled} />
        </>
      )}
    </>
  );
}
