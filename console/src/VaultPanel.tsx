import { useState } from 'react';
import { Card, ErrorNotice, Notice, ResourceView, useMutation, useResource, useText } from './ui';

type Vault = {
  enabled: boolean;
  organization_id: string;
  version: number;
  migrated: number;
  complete: boolean;
  stalled: boolean;
};

export function VaultPanel({ organization }: Readonly<{ organization: string }>) {
  const t = useText(), resource = useResource<Vault>('/api/privacy/vault');
  const mutation = useMutation();
  const [reason, setReason] = useState('');
  async function rotate(vault: Vault) {
    if (!vault.complete || vault.organization_id !== organization || reason.trim().length < 8 || mutation.pending) return;
    try {
      await mutation.run('/api/privacy/vault/rotate', 'POST', {
        version: vault.version, organization_id: organization, reason: reason.trim(),
      });
      setReason('');
      resource.reload();
    } catch { /* Keep the reason while the operator verifies their session. */ }
  }
  return <ResourceView resource={resource}>{vault => {
    if (!vault.enabled || vault.organization_id !== organization) return null;
    return <Card title={t('vaultTitle')}>
      <p>{t('vaultProgress', [vault.version, vault.migrated])}</p>
      {vault.complete ? <form className="form-grid" onSubmit={e => { e.preventDefault(); void rotate(vault); }}>
        <Notice>{t('vaultHelp')}</Notice>
        <label>{t('privacyChangeReason')}<textarea required minLength={8} maxLength={1000} value={reason} onChange={e => setReason(e.target.value)}/></label>
        <ErrorNotice error={mutation.error}/>
        <button type="submit" className="button primary" disabled={mutation.pending || reason.trim().length < 8}>{t('vaultRotate')}</button>
      </form> : vault.stalled ? <Notice tone="warning">{t('vaultStalled')}</Notice> : <Notice>{t('vaultMigrating')}</Notice>}
      <button type="button" className="button" disabled={mutation.pending} onClick={() => resource.reload()}>{t('refresh')}</button>
    </Card>;
  }}</ResourceView>;
}
