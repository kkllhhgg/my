import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { buffer } from '@kit.ArkTS';

export interface VaultRecord {
  id: string;
  site: string;
  username: string;
  password: string;
  notes: string;
}
interface Box { nonce: string; ciphertext: string; tag: string; }
interface Wrapped { salt: string; box: Box; }
interface VaultFile { version: number; password: Wrapped; recovery: Wrapped; data: Box; }

const ITERATIONS: number = 600000;
function hex(data: Uint8Array): string {
  let out: string = '';
  for (let i = 0; i < data.length; i++) { out += data[i].toString(16).padStart(2, '0'); }
  return out;
}
function unhex(s: string): Uint8Array {
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(s)) { throw new Error('Invalid encoding'); }
  let out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) { out[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16); }
  return out;
}
function bytes(s: string): Uint8Array { return new Uint8Array(buffer.from(s, 'utf-8').buffer); }
function stringFrom(data: Uint8Array): string { return buffer.from(data).toString('utf-8'); }
function random(n: number): Uint8Array { return cryptoFramework.createRandom().generateRandomSync(n).data; }
async function derive(secret: string, salt: Uint8Array): Promise<Uint8Array> {
  const spec: cryptoFramework.PBKDF2Spec = { algName: 'PBKDF2', password: secret, salt: salt,
    iterations: ITERATIONS, keySize: 32 };
  return (await cryptoFramework.createKdf('PBKDF2|SHA256').generateSecret(spec)).data;
}
async function aesKey(key: Uint8Array): Promise<cryptoFramework.SymKey> {
  return cryptoFramework.createSymKeyGenerator('AES256').convertKey({ data: key });
}
function params(nonce: Uint8Array, tag: Uint8Array): cryptoFramework.GcmParamsSpec {
  return { algName: 'GcmParamsSpec', iv: { data: nonce }, aad: { data: bytes('harmony-vault-v1') },
    authTag: { data: tag } };
}
async function encrypt(key: Uint8Array, data: Uint8Array): Promise<Box> {
  const nonce = random(12);
  const cipher = cryptoFramework.createCipher('AES256|GCM');
  await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, await aesKey(key), params(nonce, new Uint8Array(16)));
  const encrypted = await cipher.update({ data: data });
  const tag = await cipher.doFinal(null);
  return { nonce: hex(nonce), ciphertext: hex(encrypted.data), tag: hex(tag.data) };
}
async function decrypt(key: Uint8Array, box: Box): Promise<Uint8Array> {
  const cipher = cryptoFramework.createCipher('AES256|GCM');
  await cipher.init(cryptoFramework.CryptoMode.DECRYPT_MODE, await aesKey(key), params(unhex(box.nonce), unhex(box.tag)));
  const plaintext = await cipher.update({ data: unhex(box.ciphertext) });
  await cipher.doFinal(null); // Never return unauthenticated plaintext.
  return plaintext.data;
}
async function wrap(key: Uint8Array, secret: string): Promise<Wrapped> {
  const salt = random(16);
  return { salt: hex(salt), box: await encrypt(await derive(secret, salt), key) };
}
async function unwrap(wrapped: Wrapped, secret: string): Promise<Uint8Array> {
  return decrypt(await derive(secret, unhex(wrapped.salt)), wrapped.box);
}

export class Vault {
  private store: preferences.Preferences;
  private file: VaultFile | null = null;
  private key: Uint8Array | null = null;
  records: VaultRecord[] = [];
  private constructor(store: preferences.Preferences) { this.store = store; }
  static async open(context: common.Context): Promise<Vault> {
    return new Vault(await preferences.getPreferences(context, { name: 'encrypted-vault' }));
  }
  hasVault(): boolean { return this.store.hasSync('vault'); }
  private async saveFile(file: VaultFile): Promise<void> {
    await this.store.put('vault', JSON.stringify(file));
    await this.store.flush();
  }
  async create(password: string): Promise<string> {
    if (this.hasVault() || password.length < 10) { throw new Error('Invalid setup'); }
    const recovery = hex(random(32));
    const key = random(32);
    const file: VaultFile = { version: 1, password: await wrap(key, password), recovery: await wrap(key, recovery),
      data: await encrypt(key, bytes('[]')) };
    await this.saveFile(file);
    this.file = file; this.key = key; this.records = [];
    return recovery;
  }
  async unlock(secret: string, recovery: boolean = false): Promise<void> {
    const raw = await this.store.get('vault', '');
    if (typeof raw !== 'string' || raw.length === 0) { throw new Error('No vault'); }
    const file = JSON.parse(raw) as VaultFile;
    if (file.version !== 1) { throw new Error('Unsupported vault'); }
    const key = await unwrap(recovery ? file.recovery : file.password, secret);
    const content = stringFrom(await decrypt(key, file.data));
    const records = JSON.parse(content) as VaultRecord[];
    if (!Array.isArray(records)) { throw new Error('Invalid vault'); }
    this.key = key; this.file = file; this.records = records;
  }
  async backup(): Promise<string> {
    if (this.key === null) { throw new Error('Locked'); }
    const raw = await this.store.get('vault', '');
    if (typeof raw !== 'string' || raw.length === 0) { throw new Error('No vault'); }
    return raw;
  }
  async restoreBackup(raw: string, secret: string, recovery: boolean): Promise<void> {
    if (raw.length === 0 || raw.length > 5000000) { throw new Error('Invalid backup size'); }
    const file = JSON.parse(raw) as VaultFile;
    if (file.version !== 1) { throw new Error('Unsupported backup'); }
    const key = await unwrap(recovery ? file.recovery : file.password, secret);
    try {
      const content = stringFrom(await decrypt(key, file.data));
      const records = JSON.parse(content) as VaultRecord[];
      if (!Array.isArray(records)) { throw new Error('Invalid backup'); }
      await this.saveFile(file);
    } finally { key.fill(0); }
    this.lock();
  }
  async resetPassword(password: string): Promise<void> {
    if (this.key === null || this.file === null || password.length < 10) { throw new Error('Invalid password'); }
    const file = this.file;
    const newPassword = await wrap(this.key, password);
    const updated: VaultFile = { version: 1, password: newPassword, recovery: file.recovery, data: file.data };
    await this.saveFile(updated); this.file = updated;
  }
  async save(records: VaultRecord[]): Promise<void> {
    if (this.key === null || this.file === null) { throw new Error('Locked'); }
    const file = this.file;
    const updated: VaultFile = { version: 1, password: file.password, recovery: file.recovery,
      data: await encrypt(this.key, bytes(JSON.stringify(records))) };
    await this.saveFile(updated); this.file = updated; this.records = records;
  }
  lock(): void {
    if (this.key !== null) { this.key.fill(0); }
    this.key = null; this.file = null; this.records = [];
  }
  static generateSecret(): string { return hex(random(24)); }
  static newId(): string { return hex(random(16)); }
}
