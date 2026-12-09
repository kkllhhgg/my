import { huks } from '@kit.UniversalKeystoreKit';
import { userAuth } from '@kit.UserAuthenticationKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { BusinessError } from '@kit.BasicServicesKit';

const ALIAS: string = 'localvault.fingerprint.v1';
function hex(b: Uint8Array): string { let s: string=''; for (let i=0; i<b.length; i++) { s+=b[i].toString(16).padStart(2,'0'); } return s; }
function unhex(s: string): Uint8Array {
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(s)) { throw new Error('Invalid encoding'); }
  let b = new Uint8Array(s.length / 2); for(let i=0;i<b.length;i++){b[i]=parseInt(s.substring(i*2,i*2+2),16);} return b;
}
interface FingerprintEnvelope { version: number; nonce: string; ciphertext: string; }
function operation(purpose: number, nonce: Uint8Array, ciphertext?: Uint8Array): huks.HuksParam[] {
  let p: huks.HuksParam[] = [
    {tag:huks.HuksTag.HUKS_TAG_ALGORITHM,value:huks.HuksKeyAlg.HUKS_ALG_AES},
    {tag:huks.HuksTag.HUKS_TAG_KEY_SIZE,value:huks.HuksKeySize.HUKS_AES_KEY_SIZE_256},
    {tag:huks.HuksTag.HUKS_TAG_PURPOSE,value:purpose},
    {tag:huks.HuksTag.HUKS_TAG_PADDING,value:huks.HuksKeyPadding.HUKS_PADDING_NONE},
    {tag:huks.HuksTag.HUKS_TAG_BLOCK_MODE,value:huks.HuksCipherMode.HUKS_MODE_GCM},
    {tag:huks.HuksTag.HUKS_TAG_NONCE,value:nonce},
    {tag:huks.HuksTag.HUKS_TAG_ASSOCIATED_DATA,value:new Uint8Array([108,111,99,97,108,118,97,117,108,116,49])}
  ];
  if (ciphertext !== undefined) {
    if (ciphertext.length < 16) { throw new Error('Invalid fingerprint envelope'); }
    p.push({tag:huks.HuksTag.HUKS_TAG_AE_TAG,value:ciphertext.slice(ciphertext.length-16)});
  }
  return p;
}
function authenticate(challenge: Uint8Array): Promise<Uint8Array> {
  return new Promise<Uint8Array>((resolve, reject) => {
    try {
      const params: userAuth.AuthParam = {challenge:challenge,authType:[userAuth.UserAuthType.FINGERPRINT],authTrustLevel:userAuth.AuthTrustLevel.ATL3};
      const widget: userAuth.WidgetParam = {title:'验证指纹以解锁密码库'};
      const auth = userAuth.getUserAuthInstance(params,widget);
      auth.on('result', {onResult: (result: userAuth.UserAuthResult) => {
        if (result.result === 12500000 && result.token !== undefined) { resolve(result.token); }
        else { reject(new Error('Fingerprint authentication failed')); }
      }});
      auth.start();
    } catch (_) { reject(new Error('Fingerprint unavailable')); }
  });
}
export class Fingerprint {
  static async wrap(dataKey: Uint8Array): Promise<string> {
    const empty: huks.HuksOptions = { properties: [] };
    try { await huks.deleteKeyItem(ALIAS,empty); } catch (_) {}
    const properties: huks.HuksParam[] = [
      {tag:huks.HuksTag.HUKS_TAG_ALGORITHM,value:huks.HuksKeyAlg.HUKS_ALG_AES},
      {tag:huks.HuksTag.HUKS_TAG_KEY_SIZE,value:huks.HuksKeySize.HUKS_AES_KEY_SIZE_256},
      {tag:huks.HuksTag.HUKS_TAG_PURPOSE,value:huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT | huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT},
      {tag:huks.HuksTag.HUKS_TAG_BLOCK_MODE,value:huks.HuksCipherMode.HUKS_MODE_GCM},
      {tag:huks.HuksTag.HUKS_TAG_PADDING,value:huks.HuksKeyPadding.HUKS_PADDING_NONE},
      {tag:huks.HuksTag.HUKS_TAG_USER_AUTH_TYPE,value:huks.HuksUserAuthType.HUKS_USER_AUTH_TYPE_FINGERPRINT},
      {tag:huks.HuksTag.HUKS_TAG_KEY_AUTH_ACCESS_TYPE,value:huks.HuksAuthAccessType.HUKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL},
      {tag:huks.HuksTag.HUKS_TAG_CHALLENGE_TYPE,value:huks.HuksChallengeType.HUKS_CHALLENGE_TYPE_NORMAL},
      {tag:huks.HuksTag.HUKS_TAG_KEY_AUTH_PURPOSE,value:huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT}
    ];
    try { await huks.generateKeyItem(ALIAS,{properties:properties}); }
    catch (error) { console.error('Fingerprint generate error code: ' + (error as BusinessError).code); throw new Error("Fingerprint operation failed"); }
    const nonce=cryptoFramework.createRandom().generateRandomSync(12).data;
    const opts: huks.HuksOptions={properties:operation(huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT,nonce),inData:dataKey};
    let session: huks.HuksSessionHandle;
    try { session=await huks.initSession(ALIAS,opts); }
    catch (error) { console.error('Fingerprint encrypt init error code: ' + (error as BusinessError).code); throw new Error("Fingerprint operation failed"); }
    let result: huks.HuksReturnResult;
    try { result=await huks.finishSession(session.handle,opts); }
    catch (error) { console.error('Fingerprint encrypt finish error code: ' + (error as BusinessError).code); throw new Error("Fingerprint operation failed"); }
    if (result.outData === undefined) { throw new Error('Key wrapping failed'); }
    const out: FingerprintEnvelope={version:1,nonce:hex(nonce),ciphertext:hex(result.outData)};
    return JSON.stringify(out);
  }
  static async unwrap(raw: string): Promise<Uint8Array> {
    const envelope=JSON.parse(raw) as FingerprintEnvelope;
    if(envelope.version!==1) { throw new Error('Unsupported fingerprint envelope'); }
    const nonce=unhex(envelope.nonce), encrypted=unhex(envelope.ciphertext);
    const opts: huks.HuksOptions={properties:operation(huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT,nonce,encrypted),inData:encrypted.slice(0,encrypted.length-16)};
    const session=await huks.initSession(ALIAS,opts);
    if (session.challenge === undefined) { throw new Error('Missing challenge'); }
    const token=await authenticate(session.challenge);
    const result=await huks.finishSession(session.handle,opts,token);
    if (result.outData === undefined || result.outData.length !== 32) { throw new Error('Fingerprint unwrap failed'); }
    return result.outData;
  }
}
