import { cryptoFramework } from '@kit.CryptoArchitectureKit';

@Entry
@Component
struct Index {
  @State result: string = '尚未在手机上运行自检';
  @State running: boolean = false;

  async runCryptoCheck(): Promise<void> {
    this.running = true;
    this.result = '正在检查系统加密接口…';
    try {
      // Public test vector only. No user passwords or vault data are processed here.
      const spec: cryptoFramework.PBKDF2Spec = {
        algName: 'PBKDF2', password: 'password', salt: new Uint8Array([115, 97, 108, 116]),
        iterations: 1, keySize: 32
      };
      const derived = await cryptoFramework.createKdf('PBKDF2|SHA256').generateSecret(spec);
      const expected = '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b';
      let actual: string = '';
      for (let i = 0; i < derived.data.length; i++) {
        actual += derived.data[i].toString(16).padStart(2, '0');
      }
      if (actual !== expected) {
        throw new Error('PBKDF2 test vector mismatch');
      }
      const key = await cryptoFramework.createSymKeyGenerator('AES256').convertKey(derived);
      const params: cryptoFramework.GcmParamsSpec = {
        algName: 'GcmParamsSpec',
        iv: cryptoFramework.createRandom().generateRandomSync(12),
        aad: { data: new Uint8Array(0) },
        authTag: { data: new Uint8Array(16) }
      };
      const original: cryptoFramework.DataBlob = { data: new Uint8Array([1, 2, 3, 4]) };
      const encryptor = cryptoFramework.createCipher('AES256|GCM');
      await encryptor.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, key, params);
      const ciphertext = await encryptor.update(original);
      params.authTag = await encryptor.doFinal(null);
      const decryptor = cryptoFramework.createCipher('AES256|GCM');
      await decryptor.init(cryptoFramework.CryptoMode.DECRYPT_MODE, key, params);
      const plaintext = await decryptor.update(ciphertext);
      await decryptor.doFinal(null);
      if (plaintext.data.toString() !== original.data.toString()) {
        throw new Error('AES-GCM roundtrip mismatch');
      }
      params.authTag.data[0] = params.authTag.data[0] ^ 1;
      let rejected: boolean = false;
      try {
        const invalid = cryptoFramework.createCipher('AES256|GCM');
        await invalid.init(cryptoFramework.CryptoMode.DECRYPT_MODE, key, params);
        await invalid.update(ciphertext);
        await invalid.doFinal(null);
      } catch (_) {
        rejected = true;
      }
      if (!rejected) {
        throw new Error('AES-GCM authentication failed to reject tampering');
      }
      this.result = '自检通过：密钥派生、加解密和篡改检测。';
    } catch (_) {
      this.result = '自检失败：请勿使用此开发版保存密码。';
    } finally {
      this.running = false;
    }
  }

  build() {
    Column({ space: 18 }) {
      Text('密码库开发版').fontSize(28).fontWeight(FontWeight.Bold)
      Text('密码管理、存储和恢复功能尚未完成，请勿输入真实密码。').fontSize(16)
      Button(this.running ? '正在自检' : '运行加密接口自检')
        .enabled(!this.running)
        .onClick(() => { this.runCryptoCheck(); })
      Text(this.result).fontSize(16)
    }
    .width('100%').height('100%').padding(24).justifyContent(FlexAlign.Center)
  }
}
