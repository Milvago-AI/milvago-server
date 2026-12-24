import { expect, test } from 'vitest';
import { parseRecovery } from './CertificateRecovery';
const request = {organization_id:'one',device_id:'two',previous_sha384:'A'.repeat(64),csr:'A'.repeat(256)};
test('only accepts a bounded public request for the selected organization and device', () => {
  const parse = (input:string) => parseRecovery(input,'one','two');
  expect(parse(JSON.stringify(request))).toEqual(request);
  for (const change of [{device_id:'other'},{organization_id:'other'},{private_key:'secret'},{csr:42},{csr:'!'.repeat(256)},{previous_sha384:''}]) {
    expect(parse(JSON.stringify({...request,...change}))).toBeUndefined();
  }
  for (const raw of ['null','[]','{}','data:image/png;base64,AAAA','{',' '.repeat(32769)]) expect(parse(raw)).toBeUndefined();
});
