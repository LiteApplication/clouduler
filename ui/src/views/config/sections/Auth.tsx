import { AdvancedSettings } from '../../../components/AdvancedSettings';
import { useEffect, useState } from 'react';
import { api, ApiError } from '../../../api/client';
import type { ClusterConfig, OidcClientSecretStatus } from '../../../api/types';
import { Icon } from '../../../components/Icon';
import { CheckboxField, DurationField, TextField } from '../../../components/FormFields';
import type { SectionProps } from './types';

export function AuthSection({ draft, setDraft, disabled }: SectionProps) {
  const a = draft.auth;
  const set = (patch: Partial<ClusterConfig['auth']>) => setDraft({ ...draft, auth: { ...a, ...patch } });
  const hasOidc = a.oidc != null;

  return (
    <div className="card">
      <p className="muted">This is how people sign in to Clouduler itself. Looking for app login? See Service login.</p>
      <CheckboxField
        id="auth-apikeys"
        label="Allow API keys"
        value={a.api_keys}
        onChange={(api_keys) => set({ api_keys })}
        disabled={disabled}
        configKey="auth.api_keys"
      />
      <DurationField
        id="auth-ttl"
        label="Stay signed in for"
        value={a.session_ttl}
        onChange={(session_ttl) => set({ session_ttl })}
        hint="e.g. 12h"
        configKey="auth.session_ttl"
        disabled={disabled}
      />
      <CheckboxField
        id="auth-oidc-enabled"
        label="Sign in with OIDC"
        value={hasOidc}
        onChange={(enabled) =>
          set({
            oidc: enabled
              ? {
                  issuer: '',
                  client_id: '',
                  scopes: ['openid', 'profile', 'email'],
                  admin_claim: 'groups',
                  admin_value: null,
                  username_claim: 'preferred_username',
                }
              : null,
          })
        }
        configKey="auth.oidc"
        disabled={disabled}
      />
      {a.oidc && (
        <div className="card" style={{ marginTop: 8 }}>
          <TextField
            id="oidc-issuer"
            label="Issuer URL"
            value={a.oidc.issuer}
            onChange={(issuer) => set({ oidc: { ...a.oidc!, issuer } })}
            hint="https://…"
            configKey="auth.oidc.issuer"
            disabled={disabled}
          />
          <TextField
            id="oidc-clientid"
            label="Client ID"
            value={a.oidc.client_id}
            onChange={(client_id) => set({ oidc: { ...a.oidc!, client_id } })}
            configKey="auth.oidc.client_id"
            disabled={disabled}
          />
          {/* The client secret is its own sealed secret, independent of `a.oidc`
              and the rest of the draft (see OidcClientSecret). Kept settable
              even while OIDC is being configured, so a secret can be staged
              ahead of turning it on. */}
          <OidcClientSecret disabled={disabled} />
          <TextField
            id="oidc-adminclaim"
            label="Admin group claim"
            value={a.oidc.admin_claim}
            onChange={(admin_claim) => set({ oidc: { ...a.oidc!, admin_claim } })}
            hint="e.g. groups"
            configKey="auth.oidc.admin_claim"
            disabled={disabled}
          />
          <TextField
            id="oidc-adminvalue"
            label="Admin group value"
            value={a.oidc.admin_value ?? ''}
            onChange={(v) => set({ oidc: { ...a.oidc!, admin_value: v || null } })}
            configKey="auth.oidc.admin_value"
            disabled={disabled}
          />
          <AdvancedSettings>
            <TextField
              id="oidc-usernameclaim"
              label="Username claim"
              value={a.oidc.username_claim}
              onChange={(username_claim) => set({ oidc: { ...a.oidc!, username_claim } })}
              hint="e.g. preferred_username"
              configKey="auth.oidc.username_claim"
              disabled={disabled}
            />
          </AdvancedSettings>
        </div>
      )}
    </div>
  );
}

/**
 * The client secret, set here rather than by naming a file the operator has
 * to create over ssh first.
 *
 * It sits outside the config draft on purpose, same reasoning as
 * `CloudflareToken`. The secret is written by its own endpoint the moment
 * Save is pressed, not on Apply, because it is not a config value that can be
 * diffed or rolled back. Sealed and replicated as a cluster secret, so every
 * node has it, and can be rotated at any time by submitting a new one; it
 * just overwrites the old.
 */
function OidcClientSecret({ disabled }: { disabled: boolean }) {
  return (
    <ClientSecretForm
      id="oidc-secret"
      disabled={disabled}
      load={() => api.oidcClientSecret()}
      save={(v) => api.setOidcClientSecret(v)}
      placeholder="OIDC client secret"
    />
  );
}

/** Write-only sealed client secret form, shared by the dashboard sign-in and
 *  the service login; only the endpoints and copy differ. */
export function ClientSecretForm({
  id,
  disabled,
  load,
  save: saveSecret,
  placeholder,
}: {
  id: string;
  disabled: boolean;
  load: () => Promise<OidcClientSecretStatus>;
  save: (secret: string) => Promise<void>;
  placeholder: string;
}) {
  const [status, setStatus] = useState<OidcClientSecretStatus | null>(null);
  const [secret, setSecret] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    load()
      .then(setStatus)
      .catch(() => setStatus(null));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await saveSecret(secret.trim());
      setSecret('');
      setStatus(await load());
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'could not save the client secret');
    } finally {
      setBusy(false);
    }
  };

  if (!status) {
    return (
      <p className="loading">
        <span className="spinner" /> Checking the client secret...
      </p>
    );
  }

  return (
    <div className="field">
      <div className="fld__head">
        <label htmlFor={id}>Client secret</label>
      </div>
      {status.configured && (
        <p className="muted">A secret is stored.</p>
      )}
      <input
        id={id}
        type="password"
        value={secret}
        onChange={(e) => setSecret(e.target.value)}
        placeholder={placeholder}
        autoComplete="new-password"
        disabled={disabled || busy}
      />
      {error && (
        <span className="field-error">
          <Icon name="alert-circle" /> {error}
        </span>
      )}
      <div className="btn-row" style={{ marginTop: 8 }}>
        <button onClick={save} disabled={disabled || busy || secret.trim().length === 0}>
          {busy ? <span className="spinner" /> : <Icon name="key" />}
          {busy ? 'Saving...' : status.configured ? 'Rotate secret' : 'Save secret'}
        </button>
      </div>
    </div>
  );
}
