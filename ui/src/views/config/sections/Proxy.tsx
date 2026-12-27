import { AdvancedSettings } from '../../../components/AdvancedSettings';
import { CheckboxField, PortField, TextField } from '../../../components/FormFields';
import type { SectionProps } from './types';
import { DnsServerFields } from './Dns';

export function ProxySection({ draft, setDraft, disabled }: SectionProps) {
  const p = draft.proxy;
  const set = (patch: Partial<typeof p>) => setDraft({ ...draft, proxy: { ...p, ...patch } });
  return (
    <div className="card">
      <CheckboxField
        id="proxy-enabled"
        label="Run the reverse proxy"
        value={p.enabled}
        onChange={(enabled) => set({ enabled })}
        configKey="proxy.enabled"
        disabled={disabled}
      />
      <CheckboxField
        id="proxy-acme-enabled"
        label="Issue certificates automatically"
        value={p.acme.enabled}
        onChange={(enabled) => set({ acme: { ...p.acme, enabled } })}
        configKey="proxy.acme.enabled"
        disabled={disabled || !p.enabled}
      />
      {p.acme.enabled && (
        <>
          <TextField
            id="proxy-acme-contact"
            label="Contact email"
            value={p.acme.contact_email ?? ''}
            onChange={(v) => set({ acme: { ...p.acme, contact_email: v || null } })}
            hint="you@example.com"
            configKey="proxy.acme.contact_email"
            disabled={disabled}
          />
        </>
      )}
      <DnsServerFields draft={draft} setDraft={setDraft} disabled={disabled} />
      <AdvancedSettings>
        <PortField
          id="proxy-http-port"
          label="HTTP port"
          value={p.http_port}
          onChange={(http_port) => set({ http_port })}
          hint="e.g. 80"
          configKey="proxy.http_port"
          disabled={disabled || !p.enabled}
        />
        <PortField
          id="proxy-https-port"
          label="HTTPS port"
          value={p.https_port}
          onChange={(https_port) => set({ https_port })}
          hint="e.g. 443"
          configKey="proxy.https_port"
          disabled={disabled || !p.enabled}
        />
        {p.acme.enabled && (
          <TextField
            id="proxy-acme-directory"
            label="ACME directory URL"
            value={p.acme.directory_url ?? ''}
            onChange={(v) => set({ acme: { ...p.acme, directory_url: v || null } })}
            hint="https://…/directory"
            configKey="proxy.acme.directory_url"
            disabled={disabled}
          />
        )}
        {p.dns_server?.enabled && (
          <PortField
            id="proxy-dns-server-port"
            label="DNS server port"
            value={p.dns_server.port}
            onChange={(port) => set({ dns_server: { ...p.dns_server!, port } })}
            hint="e.g. 53"
            configKey="proxy.dns_server.port"
            disabled={disabled}
          />
        )}
      </AdvancedSettings>
      <p className="field-hint">
        Static/external backends and redirects apply immediately from the Redirects page, since they live outside
        cluster.yaml. See the{' '}
        <a href="https://clouduler.liteapp.fr/docs/features/proxy-and-tls" target="_blank" rel="noreferrer">
          proxy documentation
        </a>
        .
      </p>
    </div>
  );
}
