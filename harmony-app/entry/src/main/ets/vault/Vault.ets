import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { buffer } from '@kit.ArkTS';
import { Fingerprint } from './Fingerprint';
import { DeviceKey } from './DeviceKey';

export interface VaultRecord {
  id: string;
  site: string;
  username: string;
  password: string;
  notes: string;
  kind?: string;
  folderId?: string;
}
interface Box { nonce: string; ciphertext: string; tag: string; }
interface Wrapped { salt: string; box: Box; }
interface VaultFile { version: number; password: Wrapped; recovery: Wrapped; data: Box; pendingRecovery?: Box; deviceWrapped?: string; }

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
  private lockGeneration: number = 0;
  records: VaultRecord[] = [];
  private constructor(store: preferences.Preferences) { this.store = store; }
  static async open(context: common.Context): Promise<Vault> {
    // Keep the earlier test vault untouched; the personal vault begins empty.
    return new Vault(await preferences.getPreferences(context, { name: 'isolated-folder-test-20261210' }));
  }
  hasVault(): boolean { return this.store.hasSync('vault'); }
  hasMaster(): boolean {
    const raw=this.store.getSync('vault','');
    if (typeof raw !== 'string' || raw.length===0) { return false; }
    const file=JSON.parse(raw) as VaultFile;
    if (file.version!==1) { throw new Error('Unsupported vault'); }
    return file.deviceWrapped === undefined;
  }
  async createLocal(): Promise<void> {
    if (this.hasVault()) { throw new Error('Vault already exists'); }
    const key=random(32);
    try {
      const none: Wrapped={salt:'',box:{nonce:'',ciphertext:'',tag:''}};
      const file: VaultFile={version:1,password:none,recovery:none,data:await encrypt(key,bytes('[]')),
        deviceWrapped:await DeviceKey.wrap(key)};
      await this.saveFile(file); this.file=file; this.key=key.slice(); this.records=[];
    } finally { key.fill(0); }
  }
  async unlockLocal(): Promise<void> {
    const raw=await this.store.get('vault','');
    if (typeof raw !== 'string' || raw.length===0) { throw new Error('No vault'); }
    const file=JSON.parse(raw) as VaultFile;
    if (file.version!==1 || file.deviceWrapped===undefined) { throw new Error('Master password required'); }
    const key=await DeviceKey.unwrap(file.deviceWrapped);
    try {
      const records=JSON.parse(stringFrom(await decrypt(key,file.data))) as VaultRecord[];
      if (!Array.isArray(records)) { throw new Error('Invalid vault'); }
      this.file=file; this.key=key.slice(); this.records=records;
    } finally { key.fill(0); }
  }
  async setMaster(password: string): Promise<string> {
    if (this.file===null || this.key===null || password.length<10) { throw new Error('Invalid setup'); }
    if (this.file.deviceWrapped===undefined) { throw new Error('Master already set'); }
    const file=this.file; const key=this.key.slice(); const generation=this.lockGeneration;
    try {
      const recovery=hex(random(32));
      const updated:VaultFile={version:1,password:await wrap(key,password),recovery:await wrap(key,recovery),
        data:file.data,pendingRecovery:await encrypt(key,bytes(recovery))};
      if (generation!==this.lockGeneration) { throw new Error('Locked'); }
      await this.saveFile(updated); this.file=updated;
      return recovery;
    } finally { key.fill(0); }
  }
  async disableFingerprint(): Promise<void> {
    if (this.key===null) { throw new Error('Locked'); }
    await this.store.delete('fingerprint'); await this.store.flush();
    await Fingerprint.clear();
  }
  hasFingerprint(): boolean { return this.store.hasSync('fingerprint'); }
  async enableFingerprint(): Promise<void> {
    if (this.key === null) { throw new Error('Locked'); }
    const generation=this.lockGeneration; const key=this.key.slice();
    try {
      const wrapped=await Fingerprint.wrap(key);
      if (generation!==this.lockGeneration) { throw new Error('Locked'); }
      await this.store.put('fingerprint',wrapped); await this.store.flush();
    } finally { key.fill(0); }
  }
  async unlockFingerprint(): Promise<void> {
    const raw=await this.store.get('fingerprint','');
    if (typeof raw !== 'string' || raw.length===0) { throw new Error('Fingerprint not configured'); }
    const key=await Fingerprint.unwrap(raw);
    try {
      const vaultRaw=await this.store.get('vault','');
      if (typeof vaultRaw !== 'string' || vaultRaw.length===0) { throw new Error('No vault'); }
      const file=JSON.parse(vaultRaw) as VaultFile;
      if (file.version!==1) { throw new Error('Unsupported vault'); }
      const records=JSON.parse(stringFrom(await decrypt(key,file.data))) as VaultRecord[];
      if (!Array.isArray(records)) { throw new Error('Invalid vault'); }
      this.key=key.slice(); this.file=file; this.records=records;
    } finally { key.fill(0); }
  }
  private async saveFile(file: VaultFile): Promise<void> {
    await this.store.put('vault', JSON.stringify(file));
    await this.store.flush();
  }
  async create(password: string): Promise<string> {
    if (this.hasVault() || password.length < 10) { throw new Error('Invalid setup'); }
    const recovery = hex(random(32));
    const key = random(32);
    const file: VaultFile = { version: 1, password: await wrap(key, password), recovery: await wrap(key, recovery),
      data: await encrypt(key, bytes('[]')), pendingRecovery: await encrypt(key, bytes(recovery)) };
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
  async regenerateRecovery(): Promise<string> {
    if (this.key===null || this.file===null || this.file.deviceWrapped!==undefined) { throw new Error('Master password required'); }
    const file=this.file; const key=this.key.slice(); const generation=this.lockGeneration;
    try {
      const recovery=hex(random(32));
      const updated:VaultFile={version:1,password:file.password,recovery:await wrap(key,recovery),
        data:file.data,pendingRecovery:await encrypt(key,bytes(recovery))};
      if (generation!==this.lockGeneration) { throw new Error('Locked'); }
      await this.saveFile(updated); this.file=updated;
      return recovery;
    } finally { key.fill(0); }
  }
  async pendingRecovery(): Promise<string> {
    if (this.key === null || this.file === null || this.file.pendingRecovery === undefined) { return ''; }
    return stringFrom(await decrypt(this.key, this.file.pendingRecovery));
  }
  async acknowledgeRecovery(): Promise<void> {
    if (this.key === null || this.file === null) { throw new Error('Locked'); }
    const f = this.file;
    const updated: VaultFile = { version: 1, password: f.password, recovery: f.recovery, data: f.data };
    await this.saveFile(updated); this.file = updated;
  }
  async backup(): Promise<string> {
    if (this.key === null || this.file === null) { throw new Error('Locked'); }
    if (this.file.deviceWrapped !== undefined) { throw new Error('Set a master password before exporting a portable backup'); }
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
      await this.store.delete('fingerprint'); await this.store.flush();
    } finally { key.fill(0); }
    this.lock();
  }
  async resetPassword(password: string): Promise<void> {
    if (this.key === null || this.file === null || password.length < 10) { throw new Error('Invalid password'); }
    const file = this.file; const generation = this.lockGeneration;
    const key = this.key.slice();
    try {
      const newPassword = await wrap(key, password);
      if (generation !== this.lockGeneration) { throw new Error('Locked'); }
      const updated: VaultFile = { version: 1, password: newPassword, recovery: file.recovery, data: file.data, pendingRecovery: file.pendingRecovery };
      await this.saveFile(updated); this.file = updated;
    } finally { key.fill(0); }
  }
  async save(records: VaultRecord[]): Promise<void> {
    if (this.key === null || this.file === null) { throw new Error('Locked'); }
    const file = this.file; const generation = this.lockGeneration;
    const key = this.key.slice();
    try {
      const data = await encrypt(key, bytes(JSON.stringify(records)));
      if (generation !== this.lockGeneration) { throw new Error('Locked'); }
      const updated: VaultFile = { version: 1, password: file.password, recovery: file.recovery,
        data: data, pendingRecovery: file.pendingRecovery, deviceWrapped: file.deviceWrapped };
      await this.saveFile(updated); this.file = updated; this.records = records;
    } finally { key.fill(0); }
  }
  lock(): void {
    this.lockGeneration++;
    if (this.key !== null) { this.key.fill(0); }
    this.key = null; this.file = null; this.records = [];
  }
  static async localModeSelfTest(context: common.Context): Promise<void> {
    const name='local-mode-test-' + hex(random(16));
    const store=await preferences.getPreferences(context,{name:name});
    const vault=new Vault(store);
    try {
      await vault.createLocal();
      if (vault.hasMaster()) { throw new Error('Unexpected master password'); }
      const record:VaultRecord={id:'synthetic',site:'example.test',username:'test',password:'not-real',notes:''};
      const folder:VaultRecord={id:'folder-test',kind:'folder',site:'测试',username:'',password:'',notes:''};
      const categorized:VaultRecord={id:'inside-folder',site:'other.test',username:'user',password:'dummy',notes:'',folderId:'folder-test'};
      await vault.save([record,folder,categorized]); vault.lock(); await vault.unlockLocal();
      if (vault.records.length!==3 || vault.records[0].id!=='synthetic' ||
          vault.records[1].kind!=='folder' || vault.records[2].folderId!=='folder-test') { throw new Error('Local reopen failed'); }
      const recovery=await vault.setMaster('temporary-master-123');
      if (!vault.hasMaster()) { throw new Error('Master not enabled'); }
      vault.lock();
      let localRejected:boolean=false;
      try { await vault.unlockLocal(); } catch (_) { localRejected=true; }
      if (!localRejected) { throw new Error('Local bypass still enabled'); }
      await vault.unlock(recovery,true);
      if (vault.records.length!==3 || vault.records[0].id!=='synthetic' || vault.records[2].folderId!=='folder-test') { throw new Error('Recovery failed'); }
    } finally { vault.lock(); await preferences.deletePreferences(context,{name:name}); }
  }
  static async recoverySelfTest(context: common.Context): Promise<void> {
    const name = 'recovery-test-' + hex(random(16));
    const store = await preferences.getPreferences(context, { name: name });
    const vault = new Vault(store);
    try {
      const recovery = await vault.create('temporary-master-123');
      const record: VaultRecord = { id:'synthetic', site:'example.test', username:'test', password:'not-a-real-password', notes:'' };
      await vault.save([record]);
      const backup = await vault.backup();
      vault.lock();
      let rejected: boolean = false;
      try { await vault.unlock('incorrect-recovery', true); } catch (_) { rejected = true; }
      if (!rejected) { throw new Error('Wrong recovery key accepted'); }
      await vault.unlock(recovery, true);
      if (vault.records.length !== 1 || vault.records[0].id !== 'synthetic') { throw new Error('Recovery record mismatch'); }
      await vault.resetPassword('temporary-replacement-456');
      vault.lock();
      await vault.unlock('temporary-replacement-456');
      if (vault.records.length !== 1 || vault.records[0].id !== 'synthetic') { throw new Error('Reset password failed'); }
      await vault.restoreBackup(backup, recovery, true);
      await vault.unlock('temporary-master-123');
      if (vault.records.length !== 1 || vault.records[0].id !== 'synthetic') { throw new Error('Backup restore failed'); }
      const replacement=await vault.regenerateRecovery(); vault.lock();
      let oldRejected:boolean=false;
      try { await vault.unlock(recovery,true); } catch (_) { oldRejected=true; }
      if (!oldRejected) { throw new Error('Old recovery key still works'); }
      await vault.unlock(replacement,true);
      if (vault.records.length !== 1 || vault.records[0].id !== 'synthetic') { throw new Error('New recovery key failed'); }
      await vault.restoreBackup(backup,recovery,true); await vault.unlock(recovery,true);
      if (vault.records.length !== 1 || vault.records[0].id !== 'synthetic') { throw new Error('Old backup recovery failed'); }
    } finally {
      vault.lock();
      await preferences.deletePreferences(context, { name: name });
    }
  }
  static async selfTest(): Promise<void> {
    for (const length of [1, 17, 24, 128]) {
      if (Vault.generateSecret(length, false, false, false).length !== length) { throw new Error('Password length self-test failed'); }
    }
    let lengthRejected: boolean = false;
    try { Vault.generateSecret(0); } catch (_) { lengthRejected = true; }
    if (!lengthRejected) { throw new Error('Invalid password length accepted'); }
    const mixed = Vault.generateSecret(24, true, true, true);
    if (!/[0-9]/.test(mixed) || !/[a-z]/.test(mixed) || !/[A-Z]/.test(mixed) || !/[!@#$%*+?_-]/.test(mixed)) {
      throw new Error('Password character type self-test failed');
    }
    const digits = Vault.generateSecret(32, false, false, false);
    if (!/^[0-9]+$/.test(digits)) { throw new Error('Digits-only self-test failed'); }
    let shortRejected: boolean = false;
    try { Vault.generateSecret(3, true, true, true); } catch (_) { shortRejected = true; }
    if (!shortRejected) { throw new Error('Too-short password accepted'); }
    const vector: cryptoFramework.PBKDF2Spec = { algName: 'PBKDF2', password: 'password',
      salt: new Uint8Array([115,97,108,116]), iterations: 1, keySize: 32 };
    const derived = await cryptoFramework.createKdf('PBKDF2|SHA256').generateSecret(vector);
    if (hex(derived.data) !== '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b') {
      throw new Error('KDF self-test failed');
    }
    const key = random(32);
    const data = bytes('test-data');
    const box = await encrypt(key, data);
    const recovered = await decrypt(key, box);
    if (hex(recovered) !== hex(data)) { throw new Error('Cipher self-test failed'); }
    box.tag = (box.tag.substring(0, 1) === '0' ? '1' : '0') + box.tag.substring(1);
    let rejected: boolean = false;
    try { await decrypt(key, box); } catch (_) { rejected = true; }
    key.fill(0);
    if (!rejected) { throw new Error('Cipher tag self-test failed'); }
  }
  static randomIndex(limit: number): number {
    const ceiling = Math.floor(256 / limit) * limit;
    let value: number = 0;
    do { value = random(1)[0]; } while (value >= ceiling);
    return value % limit;
  }
  static generateSecret(length: number, lower: boolean = false, upper: boolean = false, symbols: boolean = false): string {
    if (!Number.isInteger(length) || length < 1 || length > 128) { throw new Error('Invalid password length'); }
    const groups: string[] = ['0123456789'];
    if (lower) { groups.push('abcdefghijklmnopqrstuvwxyz'); }
    if (upper) { groups.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ'); }
    if (symbols) { groups.push('!@#$%*+?_-'); }
    if (length < groups.length) { throw new Error('Password too short for selected character types'); }
    const alphabet = groups.join('');
    const chars: string[] = [];
    for (const group of groups) { chars.push(group.charAt(Vault.randomIndex(group.length))); }
    while (chars.length < length) { chars.push(alphabet.charAt(Vault.randomIndex(alphabet.length))); }
    for (let i = chars.length - 1; i > 0; i--) {
      const j = Vault.randomIndex(i + 1); const value = chars[i]; chars[i] = chars[j]; chars[j] = value;
    }
    return chars.join('');
  }
  static newId(): string { return hex(random(16)); }
}
