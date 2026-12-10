import { huks } from '@kit.UniversalKeystoreKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { BusinessError } from '@kit.BasicServicesKit';

const ALIAS: string = 'localvault.device.v1';
interface DeviceEnvelope { nonce: string; ciphertext: string; }
function hex(data: Uint8Array): string { let s=''; for (let i=0;i<data.length;i++) { s+=data[i].toString(16).padStart(2,'0'); } return s; }
function unhex(s: string): Uint8Array {
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(s)) { throw new Error('Invalid encoding'); }
  const out = new Uint8Array(s.length/2); for (let i=0;i<out.length;i++) { out[i]=parseInt(s.substring(i*2,i*2+2),16); } return out;
}
function params(purpose: number, iv: Uint8Array): huks.HuksParam[] {
  return [
    { tag:huks.HuksTag.HUKS_TAG_ALGORITHM, value:huks.HuksKeyAlg.HUKS_ALG_AES },
    { tag:huks.HuksTag.HUKS_TAG_KEY_SIZE, value:huks.HuksKeySize.HUKS_AES_KEY_SIZE_128 },
    { tag:huks.HuksTag.HUKS_TAG_PURPOSE, value:purpose },
    { tag:huks.HuksTag.HUKS_TAG_PADDING, value:huks.HuksKeyPadding.HUKS_PADDING_PKCS7 },
    { tag:huks.HuksTag.HUKS_TAG_BLOCK_MODE, value:huks.HuksCipherMode.HUKS_MODE_CBC },
    { tag:huks.HuksTag.HUKS_TAG_IV, value:iv }
  ];
}
export class DeviceKey {
  static async ensure(): Promise<void> {
    const empty: huks.HuksOptions={properties:[]};
    try { if (await huks.isKeyItemExist(ALIAS,empty)) { return; } }
    catch (error) { if ((error as BusinessError).code !== 12000011) { throw new Error('Device key unavailable'); } }
    const properties: huks.HuksParam[] = [
      {tag:huks.HuksTag.HUKS_TAG_ALGORITHM,value:huks.HuksKeyAlg.HUKS_ALG_AES},
      {tag:huks.HuksTag.HUKS_TAG_KEY_SIZE,value:huks.HuksKeySize.HUKS_AES_KEY_SIZE_128},
      {tag:huks.HuksTag.HUKS_TAG_PURPOSE,value:huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT | huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT},
      {tag:huks.HuksTag.HUKS_TAG_NO_AUTH_REQUIRED,value:true}
    ];
    await huks.generateKeyItem(ALIAS,{properties:properties});
  }
  static async wrap(key: Uint8Array): Promise<string> {
    await DeviceKey.ensure();
    const iv=cryptoFramework.createRandom().generateRandomSync(16).data;
    const opts: huks.HuksOptions={properties:params(huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT,iv),inData:key};
    const session=await huks.initSession(ALIAS,opts);
    const result=await huks.finishSession(session.handle,opts);
    if (result.outData===undefined) { throw new Error('Device wrapping failed'); }
    const envelope:DeviceEnvelope={nonce:hex(iv),ciphertext:hex(result.outData)};
    return JSON.stringify(envelope);
  }
  static async unwrap(raw: string): Promise<Uint8Array> {
    // Never regenerate a missing key when opening existing data.
    const e=JSON.parse(raw) as DeviceEnvelope;
    const opts:huks.HuksOptions={properties:params(huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT,unhex(e.nonce)),inData:unhex(e.ciphertext)};
    const session=await huks.initSession(ALIAS,opts);
    const result=await huks.finishSession(session.handle,opts);
    if (result.outData===undefined || result.outData.length!==32) { throw new Error('Device key unwrap failed'); }
    return result.outData;
  }
}
