import { useState } from 'react';
import { saveBlob } from './download';
import { Card, ErrorNotice, Notice, useMutation, useText } from './ui';

type Request = { organization_id: string; device_id: string; previous_sha384: string; csr: string };
type Issued = { organization_id: string; device_id: string; certificate: string };

export function parseRecovery(raw: string, org: string, device: string): Request | undefined {
  if (!raw || raw.length > 32768) return;
  try {
    const data = JSON.parse(raw);
    if (Object.keys(data).sort().join(',') !== 'csr,device_id,organization_id,previous_sha384' ||
        data.organization_id !== org || data.device_id !== device ||
        typeof data.previous_sha384 !== 'string' || typeof data.csr !== 'string' ||
        !/^[a-zA-Z0-9+/]{64}$/.test(data.previous_sha384) || data.csr.length < 100 ||
        data.csr.length > 21848 || btoa(atob(data.csr)) !== data.csr) return;
    return data;
  } catch { return; }
}

export function CertificateRecovery({ org, device }: Readonly<{ org: string; device: string }>) {
  const t = useText(), mutation = useMutation();
  const [raw, setRaw] = useState(''), [reason, setReason] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [certificate, setCertificate] = useState<Blob>();
  const input = parseRecovery(raw, org, device);
  const ready = input && confirmed && reason.trim().length >= 8 && !mutation.pending;
  async function recover() {
    if (!ready || !input) return;
    try {
      const result = await mutation.run<Issued>('/api/devices/' + encodeURIComponent(device) + '/certificate/recover', 'POST',
        {...input, reason:reason.trim()});
      if (!result || result.device_id !== device || result.organization_id !== org || !result.certificate) return;
      setCertificate(new Blob([JSON.stringify(result)], {type:'application/json'}));
      setConfirmed(false);
      setRaw('');
      setReason('');
    } catch { /* The MFA challenge or error is rendered by the console. */ }
  }
  return <Card title={t('recoverDeviceTitle')}>
    {certificate && <button type="button" className="button" onClick={() => saveBlob(certificate, 'certificate.json')}>{t('recoverDeviceSave')}</button>}
    <details>
      <summary>{t('recoverDeviceStart')}</summary>
      <form className="form-grid" onSubmit={e => {e.preventDefault(); void recover();}}>
        <Notice tone="warning">{t('recoverDeviceHelp')}</Notice>
        <label>{t('recoverDeviceRequest')}<textarea required maxLength={32768} spellCheck={false} value={raw}
          onChange={e => {setRaw(e.target.value); setConfirmed(false); setCertificate(undefined);}}/></label>
        {raw && !input && <Notice tone="warning">{t('recoverDeviceInvalid')}</Notice>}
        <label>{t('privacyChangeReason')}<textarea required minLength={8} maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)}/></label>
        <label><input type="checkbox" checked={confirmed} disabled={!input} onChange={e=>setConfirmed(e.target.checked)}/>{t('recoverDeviceConfirm')}</label>
        <ErrorNotice error={mutation.error}/>
        <button type="submit" className="button danger" disabled={!ready}>{t('recoverDeviceStart')}</button>
      </form>
    </details>
  </Card>;
}
