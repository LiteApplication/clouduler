import { AdvancedSettings } from '../../../components/AdvancedSettings';
import { api } from '../../../api/client';
import type { PortalPalette, ProxyAuthConfig } from '../../../api/types';
import { CheckOption } from '../../../ds';
import { Icon } from '../../../components/Icon';
import { RememberedIps } from '../RememberedIps';
import { CheckboxField, DurationField, SelectField, TextField } from '../../../components/FormFields';
import { managedPortalError } from '../../../lib/managedNetwork';
import type { SectionProps } from './types';
import { ClientSecretForm } from './Auth';

const PORTAL_PALETTES: Record<PortalPalette, { label: string; colors: [string, string, string]; bg: string }> = {
  grape: {
    label: 'Grape',
    colors: ['#ff5cae', '#c8f542', '#2fd0a8'],
    bg: '#150f1f',
  },
  sunset: {
    label: 'Sunset',
    colors: ['#ff8a3d', '#5cc8ff', '#ffd23d'],
    bg: '#1c1008',
  },
  ocean: {
    label: 'Ocean',
    colors: ['#2fd0e8', '#ff7a5c', '#ffd23d'],
    bg: '#08161f',
  },
  forest: {
    label: 'Forest',
    colors: ['#ffd23d', '#ff5cae', '#7be0a0'],
    bg: '#0c1a12',
  },
};

const DEFAULT_SERVICE_LOGIN: ProxyAuthConfig = {
  host: 'login',
  networks: [],
  issuer: '',
  client_id: '',
  scopes: ['openid', 'profile', 'email', 'groups'],
  groups_claim: 'groups',
  username_claim: 'preferred_username',
  session_ttl: '12h',
  remember_ip: [],
  remember_ip_ttl: '30d',
  title: 'Sign in to continue',
  palette: 'grape',
  accent: null,
};

/**
 * `proxy.auth`: the login shown to visitors of apps whose routes use the
 * `authenticated` middleware. Deliberately separate from the dashboard
 * sign-in (`auth.oidc`): its own provider client, secret and groups.
 */
export function ServiceLoginSection({ draft, setDraft, disabled }: SectionProps) {
  const a = draft.proxy.auth ?? null;
  const setAuth = (next: ProxyAuthConfig | null) => setDraft({ ...draft, proxy: { ...draft.proxy, auth: next } });
  const patch = (p: Partial<ProxyAuthConfig>) => a && setAuth({ ...a, ...p });
  const nets = Object.entries(draft.networks);
  const palette = a ? (PORTAL_PALETTES[a.palette] ?? PORTAL_PALETTES.grape) : PORTAL_PALETTES.grape;
  const validAccent = !!a?.accent && /^#[0-9a-fA-F]{6}$/.test(a.accent);

  return (
    <div className="card">
      <div className="banner banner-info">
        <Icon name="info" />{' '}
        <span>
          This logs visitors of your <strong>apps</strong> in: the apps whose proxy routes use the{' '}
          <code>authenticated</code> middleware. It is not how you sign in to Clouduler (see Sign-in), and it uses its
          own identity provider client and groups.
        </span>
      </div>
      <CheckboxField
        id="svclogin-enabled"
        label="Enable service login"
        value={a != null}
        onChange={(enabled) => setAuth(enabled ? { ...DEFAULT_SERVICE_LOGIN } : null)}
        configKey="proxy.auth"
        disabled={disabled}
      />
      {a && (
        <div className="card" style={{ marginTop: 8 }}>
          {(a.remember_ip ?? []).length > 0 && <RememberedIps />}
          {(a.remember_ip ?? []).length > 0 && (
            <DurationField
              id="svclogin-remember-ttl"
              label="Remember an IP address for"
              value={a.remember_ip_ttl ?? '30d'}
              onChange={(remember_ip_ttl) => patch({ remember_ip_ttl })}
              hint="e.g. 30d"
              configKey="proxy.auth.remember_ip_ttl"
              disabled={disabled}
            />
          )}
          <TextField
            id="svclogin-host"
            label="Portal host"
            value={a.host}
            onChange={(host) => patch({ host })}
            hint="e.g. login"
            configKey="proxy.auth.host"
            disabled={disabled}
          />
          {a.networks.some((n) => draft.networks[n]?.type === 'public') && (
            <CheckboxField
              id="svclogin-cloudflare-proxy"
              label="Proxy the portal through Cloudflare"
              value={!!a.cloudflare_proxy}
              onChange={(cloudflare_proxy) => patch({ cloudflare_proxy })}
              configKey="proxy.auth.cloudflare_proxy"
              disabled={disabled}
            />
          )}
          <div className="field">
            <label>Networks</label>
            {nets.length === 0 && <p className="muted">No networks are defined yet.</p>}
            {nets.map(([name, net]) => {
              const hasDomain = !!net.domain;
              const checked = a.networks.includes(name);
              const portalErr = managedPortalError(draft, name, 'the login page');
              return (
                <div key={name}>
                  <CheckOption
                    checked={checked}
                    disabled={disabled || (!hasDomain && !checked) || (!!portalErr && !checked)}
                    onChange={(on) =>
                      patch({
                        networks: on ? [...a.networks, name] : a.networks.filter((n) => n !== name),
                        remember_ip: on ? a.remember_ip : (a.remember_ip ?? []).filter((n) => n !== name),
                      })
                    }
                  >
                    {name}
                  </CheckOption>
                  {checked && ['internal', 'private', 'public'].includes(net.type) && (
                    <CheckOption
                      className="cl-check--nested"
                      checked={(a.remember_ip ?? []).includes(name)}
                      disabled={disabled}
                      onChange={(on) =>
                        patch({
                          remember_ip: on
                            ? [...(a.remember_ip ?? []), name]
                            : (a.remember_ip ?? []).filter((n) => n !== name),
                        })
                      }
                    >
                      Let visitors remember their IP address
                    </CheckOption>
                  )}
                </div>
              );
            })}
            {a.networks.length === 0 && (
              <span className="field-error">
                <Icon name="alert-circle" /> Pick at least one network.
              </span>
            )}
          </div>
          {a.networks.length > 0 && a.host && (
            <div className="field">
              <span className="field-hint">
                Portal hostnames. Your identity provider's client needs the redirect URI{' '}
                <code>https://&lt;portal host&gt;/callback</code> for each:
              </span>
              <ul data-testid="svclogin-portals">
                {a.networks.map((n) => (
                  <li key={n}>
                    <code>
                      {a.host}.{draft.networks[n]?.domain ?? '?'}
                    </code>
                    {' → '}
                    <code>
                      https://{a.host}.{draft.networks[n]?.domain ?? '?'}
                      /callback
                    </code>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <TextField
            id="svclogin-issuer"
            label="Issuer URL"
            value={a.issuer}
            onChange={(issuer) => patch({ issuer })}
            hint="https://…"
            configKey="proxy.auth.issuer"
            disabled={disabled}
          />
          <TextField
            id="svclogin-clientid"
            label="Client ID"
            value={a.client_id}
            onChange={(client_id) => patch({ client_id })}
            configKey="proxy.auth.client_id"
            disabled={disabled}
          />
          <ClientSecretForm
            id="svclogin-secret"
            disabled={disabled}
            load={() => api.proxyAuthClientSecret()}
            save={(v) => api.setProxyAuthClientSecret(v)}
            placeholder="Service login client secret"
          />
          <AdvancedSettings>
            <TextField
              id="svclogin-scopes"
              label="Scopes"
              value={a.scopes.join(' ')}
              onChange={(v) => patch({ scopes: v.split(/[\s,]+/).filter(Boolean) })}
              hint="Space separated, e.g. openid profile groups"
              configKey="proxy.auth.scopes"
              disabled={disabled}
            />
            {!a.scopes.includes('openid') && (
              <span className="field-error">
                <Icon name="alert-circle" /> Scopes must include openid.
              </span>
            )}
            <TextField
              id="svclogin-groupsclaim"
              label="Groups claim"
              value={a.groups_claim}
              onChange={(groups_claim) => patch({ groups_claim })}
              hint="e.g. groups"
              configKey="proxy.auth.groups_claim"
              disabled={disabled}
            />
            <TextField
              id="svclogin-usernameclaim"
              label="Username claim"
              value={a.username_claim}
              onChange={(username_claim) => patch({ username_claim })}
              hint="e.g. preferred_username"
              configKey="proxy.auth.username_claim"
              disabled={disabled}
            />
          </AdvancedSettings>
          <DurationField
            id="svclogin-ttl"
            label="Stay signed in for"
            value={a.session_ttl}
            onChange={(session_ttl) => patch({ session_ttl })}
            hint="e.g. 12h"
            configKey="proxy.auth.session_ttl"
            disabled={disabled}
          />
          <TextField
            id="svclogin-title"
            label="Portal title"
            value={a.title}
            onChange={(title) => patch({ title })}
            configKey="proxy.auth.title"
            disabled={disabled}
          />
          <SelectField<PortalPalette>
            id="svclogin-palette"
            label="Palette"
            value={a.palette}
            onChange={(p) => patch({ palette: p })}
            options={(Object.keys(PORTAL_PALETTES) as PortalPalette[]).map((k) => ({
              value: k,
              label: PORTAL_PALETTES[k].label,
            }))}
            configKey="proxy.auth.palette"
            disabled={disabled}
          />
          <div className="field">
            <label htmlFor="svclogin-accent">Accent colour</label>
            <span className="field-hint">Optional. Overrides the palette's main colour.</span>
            <div className="btn-row">
              <input
                id="svclogin-accent"
                type="color"
                value={validAccent ? a.accent! : palette.colors[0]}
                onChange={(e) => patch({ accent: e.target.value })}
                disabled={disabled}
              />
              <button type="button" onClick={() => patch({ accent: null })} disabled={disabled || !a.accent}>
                Use palette colour
              </button>
            </div>
            <div
              data-testid="svclogin-preview"
              style={{
                display: 'flex',
                gap: 6,
                padding: 8,
                borderRadius: 6,
                background: palette.bg,
                marginTop: 8,
              }}
            >
              {palette.colors.map((c, i) => (
                <span
                  key={i}
                  style={{
                    width: 28,
                    height: 28,
                    borderRadius: 4,
                    background: i === 0 && validAccent ? a.accent! : c,
                  }}
                />
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
