import { common } from '@kit.AbilityKit';
import { picker, fileIo } from '@kit.CoreFileKit';
import { pasteboard, BusinessError } from '@kit.BasicServicesKit';
import { buffer } from '@kit.ArkTS';
import { Vault, VaultRecord } from '../vault/Vault';

@Entry
@Component
struct Index {
  @StorageProp('privacyReady') privacyReady: boolean = false;
  @State ready: boolean = false;
  @State exists: boolean = false;
  @State unlocked: boolean = false;
  @State busy: boolean = false;
  @State fingerprintEnabled: boolean = false;
  @State masterEnabled: boolean = false;
  @State settingsOpen: boolean = false;
  @State recoveryMode: boolean = false;
  @State resetMode: boolean = false;
  @State recoveryNotice: string = '';
  @State restoreData: string = '';
  @State restoring: boolean = false;
  @State master: string = '';
  @State masterConfirm: string = '';
  @State search: string = '';
  @State folderName: string = '';
  @State selectedFolder: string = '';
  @State site: string = '';
  @State username: string = '';
  @State password: string = '';
  @State passwordLength: string = '24';
  @State useLower: boolean = true;
  @State useUpper: boolean = true;
  @State useSymbols: boolean = false;
  @State notes: string = '';
  @State editId: string = '';
  @State revealedId: string = '';
  @State entries: VaultRecord[] = [];
  @State message: string = '开发测试版：请勿输入真实密码。';
  private vault: Vault | null = null;
  private generation: number = 0;
  private onBackground = (): void => { this.lock(); };
  private onForeground = (): void => { this.openLocalVault(false); };

  async aboutToAppear(): Promise<void> {
    const context = getContext(this) as common.UIAbilityContext;
    context.eventHub.on('vault-background', this.onBackground);
    context.eventHub.on('vault-foreground', this.onForeground);
    try {
      this.vault = await Vault.open(context); this.exists = this.vault.hasVault();
      this.fingerprintEnabled = this.vault.hasFingerprint();
      this.masterEnabled = this.exists && this.vault.hasMaster();
      this.ready = true;
      if (!this.masterEnabled) { await this.openLocalVault(true); }
    } catch (_) { this.message = '无法打开本地存储，请重新启动应用。'; }
  }
  aboutToDisappear(): void {
    (getContext(this) as common.UIAbilityContext).eventHub.off('vault-background', this.onBackground);
    (getContext(this) as common.UIAbilityContext).eventHub.off('vault-foreground', this.onForeground);
    this.lock();
  }
  lock(): void {
    this.generation++;
    if (this.vault !== null) { this.vault.lock(); }
    this.unlocked = false; this.master = ''; this.masterConfirm = ''; this.entries = []; this.search = '';
    this.clearForm(); this.folderName = ''; this.selectedFolder = ''; this.revealedId = ''; this.recoveryNotice = ''; this.resetMode = false; this.settingsOpen = false;
  }
  async openLocalVault(createIfMissing: boolean): Promise<void> {
    if (this.vault===null || this.busy || this.masterEnabled || this.unlocked) { return; }
    if (!this.exists && !createIfMissing) { return; }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    try {
      if (!this.exists) { await vault.createLocal(); this.exists=true; }
      else { await vault.unlockLocal(); }
      if (generation!==this.generation) { vault.lock(); return; }
      this.entries=vault.records.slice(); this.unlocked=true;
      this.message='未设置主密码；数据仅能在本机解密。';
    } catch (_) { this.message='无法打开本机密码库，请不要卸载应用。'; }
    finally { this.busy=false; }
  }
  async disableFingerprint(): Promise<void> {
    if (this.vault===null || this.busy) { return; }
    this.busy=true;
    try { await this.vault.disableFingerprint(); this.fingerprintEnabled=false; this.message='指纹解锁已关闭。'; }
    catch (_) { this.message='关闭指纹失败，请重试。'; }
    finally { this.busy=false; }
  }
  clearForm(): void { this.site=''; this.username=''; this.password=''; this.notes=''; this.editId=''; }
  async enableFingerprint(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    try { await vault.enableFingerprint(); this.fingerprintEnabled=vault.hasFingerprint();
      if (generation!==this.generation) { vault.lock(); return; }
      this.message='已启用指纹快捷解锁。'; }
    catch (_) { this.message='无法启用指纹，请继续使用主密码。'; }
    finally { this.busy=false; }
  }
  async unlockFingerprint(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    try { await vault.unlockFingerprint();
      if (generation!==this.generation) { vault.lock(); this.message='应用已锁定，请重试。'; return; }
      this.unlocked=true; this.entries=vault.records.slice(); this.recoveryNotice=await vault.pendingRecovery();
      if (generation!==this.generation) { vault.lock(); this.recoveryNotice=''; return; }
      this.message='指纹解锁成功。开发测试版，请勿保存真实密码。'; }
    catch (_) { this.message='指纹不可用或验证失败，请使用主密码。'; }
    finally { this.busy=false; }
  }
  async localModeSelfTest(): Promise<void> {
    if (this.busy) { return; }
    this.busy=true; this.message='正在使用独立临时库测试本机模式…';
    try { await Vault.localModeSelfTest(getContext(this) as common.UIAbilityContext);
      this.message='本机模式与设置主密码自检通过；现有密码库未改变。'; }
    catch (error) { console.error('Local mode self-test failed: ' + (error as BusinessError).code);
      this.message='本机模式自检失败；现有密码库未改变。'; }
    finally { this.busy=false; }
  }
  async recoverySelfTest(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true; this.message='正在使用独立临时测试库验证恢复功能…';
    try { await Vault.recoverySelfTest(getContext(this) as common.UIAbilityContext);
      this.message='恢复功能自检通过；现有密码库未改变。'; }
    catch (_) { this.message='恢复功能自检失败；现有密码库未改变。'; }
    finally { this.busy=false; }
  }
  async selfTest(): Promise<void> {
    if (this.busy) { return; }
    this.busy = true; this.message = '正在自检系统加密接口…';
    try { await Vault.selfTest(); this.message = '自检通过；本开发版仍需完整真机测试和安全审查。'; }
    catch (_) { this.message = '加密自检失败，请勿使用本应用保存密码。'; }
    finally { this.busy = false; }
  }
  async copyValue(value: string): Promise<void> {
    try {
      const board = pasteboard.getSystemPasteboard();
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, value);
      const prop = data.getProperty(); prop.shareOption = pasteboard.ShareOption.LOCALDEVICE; data.setProperty(prop);
      await board.setData(data);
      const count = board.getChangeCount();
      setTimeout(() => {
        try { if (board.getChangeCount() === count) { board.clearData(); } } catch (_) {}
      }, 30000);
      this.message = '已复制；应用运行期间将在约 30 秒后尝试清除。';
    } catch (_) { this.message = '复制失败。'; }
  }
  async exportBackup(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    try {
      if (!this.masterEnabled) { this.message='请先在设置中设置主密码，再导出可恢复的加密备份。'; return; }
      const content = await this.vault.backup();
      const opts = new picker.DocumentSaveOptions(); opts.newFileNames = ['password-vault-backup.json'];
      const doc = new picker.DocumentViewPicker(getContext(this) as common.UIAbilityContext);
      const uris = await doc.save(opts);
      if (uris.length === 0) { return; }
      const file = fileIo.openSync(uris[0], fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try { fileIo.writeSync(file.fd, content); } finally { fileIo.closeSync(file); }
      this.message = '已导出加密备份。请妥善保管。';
    } catch (_) { this.message = '备份导出失败或已取消。'; }
  }
  async selectBackup(): Promise<void> {
    try {
      const doc = new picker.DocumentViewPicker(getContext(this) as common.UIAbilityContext);
      const opts = new picker.DocumentSelectOptions(); opts.maxSelectNumber = 1;
      const uris = await doc.select(opts);
      if (uris.length === 0) { return; }
      const file = fileIo.openSync(uris[0], fileIo.OpenMode.READ_ONLY);
      let total: number = 0;
      const all = new Uint8Array(5000001);
      try {
        while (total < all.length) {
          const chunk = new ArrayBuffer(Math.min(65536, all.length - total));
          const read = fileIo.readSync(file.fd, chunk);
          if (read <= 0) { break; }
          all.set(new Uint8Array(chunk, 0, read), total);
          total += read;
        }
      } finally { fileIo.closeSync(file); }
      if (total === 0 || total > 5000000) { throw new Error('Invalid backup size'); }
      this.restoreData = buffer.from(all.subarray(0, total)).toString('utf-8');
      this.restoring = true; this.master = ''; this.recoveryMode = false;
      this.message = '输入备份的主密码或恢复密钥；验证后会替换当前密码库。';
    } catch (error) {
      console.error('Backup read failed, code: ' + (error as BusinessError).code);
      this.message = '无法读取备份文件。';
    }
  }
  async restoreBackup(): Promise<void> {
    if (this.vault === null || this.busy || !this.restoring) { return; }
    this.busy = true;
    try {
      await this.vault.restoreBackup(this.restoreData, this.recoveryMode ? this.master.trim() : this.master, this.recoveryMode);
      this.restoreData=''; this.restoring=false; this.master=''; this.recoveryMode=false;
      this.exists=true; this.unlocked=false; this.masterEnabled=true; this.fingerprintEnabled=false; this.entries=[];
      this.message='备份已恢复，请使用备份对应的主密码或恢复密钥解锁。';
    } catch (_) { this.message='恢复失败：备份损坏或密码不正确，原密码库未被替换。'; }
    finally { this.busy=false; }
  }
  async authenticate(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault = this.vault;
    const generation = this.generation;
    if (!this.exists && (this.master.length < 10 || this.master !== this.masterConfirm)) { this.message = '主密码至少 10 个字符，两次输入必须一致。'; return; }
    this.busy = true;
    try {
      if (!this.exists) {
        const recovery = await vault.create(this.master);
        this.exists = true;
        if (generation !== this.generation) { vault.lock(); this.message = '创建已完成，请用主密码解锁。'; return; }
        this.recoveryNotice = recovery;
        this.unlocked = true;
        this.message = '请离线记录恢复密钥。丢失后将无法找回。';
      } else {
        await vault.unlock(this.recoveryMode ? this.master.trim() : this.master, this.recoveryMode);
        if (generation !== this.generation) { vault.lock(); return; }
        this.unlocked = true; this.entries = vault.records.slice();
        this.recoveryNotice = await vault.pendingRecovery();
        if (generation !== this.generation) { vault.lock(); this.recoveryNotice=''; return; }
        this.resetMode = this.recoveryMode; this.recoveryMode = false;
        this.message = this.resetMode ? '请输入新主密码并重设。' : '已解锁。开发测试版，请勿保存真实密码。';
      }
      this.master = ''; this.masterConfirm = '';
    } catch (_) { this.message = this.exists ? '解锁失败：密码或恢复密钥不正确，或数据损坏。' : '创建失败：主密码至少需要 10 个字符。'; }
    finally { this.busy = false; }
  }
  async regenerateRecovery(): Promise<void> {
    if (this.vault===null || this.busy || !this.masterEnabled) { return; }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    try {
      const recovery=await vault.regenerateRecovery();
      if (generation!==this.generation) { vault.lock(); return; }
      this.recoveryNotice=recovery;
      this.message='请离线保存新恢复密钥，旧密钥不再解锁当前密码库。';
    } catch (_) { this.message='生成恢复密钥失败，请重试。'; }
    finally { this.busy=false; }
  }
  async acknowledgeRecovery(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    this.busy = true;
    try { await this.vault.acknowledgeRecovery(); this.recoveryNotice=''; }
    catch (_) { this.message='确认失败，请重新解锁后再试。'; }
    finally { this.busy=false; }
  }
  async resetPassword(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    if (this.master.length < 10 || this.master !== this.masterConfirm) { this.message='主密码至少 10 个字符，两次输入必须一致。'; return; }
    const generation = this.generation; this.busy = true;
    try {
      if (!this.masterEnabled) {
        const recovery=await this.vault.setMaster(this.master);
        this.masterEnabled=true;
        if (generation !== this.generation) { this.vault.lock(); return; }
        this.recoveryNotice=recovery; this.message='请离线保存恢复密钥。';
      } else {
        await this.vault.resetPassword(this.master);
        if (generation !== this.generation) { this.vault.lock(); return; }
        this.message='主密码已更新。';
      }
      this.master=''; this.masterConfirm=''; this.resetMode=false;
    } catch (_) { this.message='重设失败：主密码至少需要 10 个字符。'; }
    finally { this.busy=false; }
  }
  generatePassword(): void {
    const value=this.passwordLength.trim();
    if (!/^[0-9]+$/.test(value)) { this.message='请输入 1 到 128 之间的密码位数。'; return; }
    const length=Number(value);
    if (!Number.isInteger(length) || length < 1 || length > 128) { this.message='请输入 1 到 128 之间的密码位数。'; return; }
    const required = 1 + (this.useLower ? 1 : 0) + (this.useUpper ? 1 : 0) + (this.useSymbols ? 1 : 0);
    if (length < required) { this.message='当前选择了 ' + required + ' 种字符，密码位数不能少于 ' + required + ' 位。'; return; }
    try { this.password=Vault.generateSecret(length, this.useLower, this.useUpper, this.useSymbols); this.message='已生成 ' + length + ' 位随机密码。'; }
    catch (_) { this.message='生成密码失败，请重试。'; }
  }
  async saveEntry(replaceId: string): Promise<void> {
    if (this.vault === null || this.busy || this.site.trim().length === 0) { this.message='请输入网站或应用名称。'; return; }
    const vault = this.vault; const generation = this.generation;
    const existing = this.entries.find((item: VaultRecord) => item.id === replaceId && item.kind !== 'folder');
    const folder = existing !== undefined ? (existing.folderId ?? '') : this.selectedFolder;
    const record: VaultRecord = { id: replaceId.length > 0 ? replaceId : Vault.newId(), site: this.site.trim(),
      username: this.username, password: this.password, notes: this.notes, folderId: folder };
    let next: VaultRecord[] = this.entries.filter((item: VaultRecord) => item.id !== replaceId);
    next.push(record); this.busy = true;
    try { await vault.save(next); if (generation !== this.generation) { vault.lock(); return; }
      this.entries = next; this.clearForm(); this.message='已保存。'; }
    catch (_) { this.message='保存失败，请重试。'; } finally { this.busy=false; }
  }
  addOrConfirm(): void {
    if (this.site.trim().length === 0) { this.message='请输入网站或应用名称。'; return; }
    if (this.editId.length > 0) { this.saveEntry(this.editId); return; }
    const matches = this.entries.filter((r: VaultRecord) => r.kind !== 'folder' && r.site.toLowerCase() === this.site.trim().toLowerCase());
    if (matches.length === 0) { this.saveEntry(''); return; }
    let choices: AlertDialogButtonOptions[] = [
      { value: '取消', action: () => {} },
      { value: '新增记录', action: () => { this.saveEntry(''); } }
    ];
    matches.forEach((item: VaultRecord) => {
      choices.push({ value: '替换：' + (item.username.length > 0 ? item.username : '无账号') ,
        action: () => { this.saveEntry(item.id); } });
    });
    AlertDialog.show({ title: '发现相同网站或应用', message: '选择新增记录、替换指定账号，或取消。', buttons: choices });
  }
  async deleteEntry(id: string): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault = this.vault; const generation = this.generation; this.busy=true;
    const next = this.entries.filter((r: VaultRecord) => r.id !== id);
    try { await vault.save(next); if (generation !== this.generation) { vault.lock(); return; }
      this.entries=next; this.message='已删除。'; }
    catch (_) { this.message='删除失败。'; } finally { this.busy=false; }
  }
  async createFolder(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const name=this.folderName.trim();
    if (name.length === 0 || name.length > 60) { this.message='请输入 1 到 60 个字符的密码库名称。'; return; }
    if (name.toLowerCase() === '默认' || this.entries.some((r:VaultRecord)=>r.kind==='folder' && r.site.toLowerCase()===name.toLowerCase())) {
      this.message='这个密码库名称已存在。'; return;
    }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    const folder:VaultRecord={id:Vault.newId(),kind:'folder',site:name,username:'',password:'',notes:''};
    const next=this.entries.concat([folder]);
    try { await vault.save(next); if (generation!==this.generation) { vault.lock(); return; }
      this.entries=next; this.folderName=''; this.selectedFolder=folder.id; this.clearForm(); this.message='密码库已创建。'; }
    catch (_) { this.message='创建密码库失败，请重试。'; } finally { this.busy=false; }
  }
  async moveRecord(record: VaultRecord, folderId: string): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    const next:VaultRecord[]=this.entries.map((r:VaultRecord):VaultRecord => {
      if (r.id !== record.id) { return r; }
      return {id:r.id,site:r.site,username:r.username,password:r.password,notes:r.notes,folderId:folderId};
    });
    try { await vault.save(next); if (generation!==this.generation) { vault.lock(); return; }
      this.entries=next; if (this.editId===record.id) { this.clearForm(); } this.message='记录已移动。'; }
    catch (_) { this.message='移动记录失败，请重试。'; } finally { this.busy=false; }
  }
  chooseFolder(record: VaultRecord): void {
    let choices:AlertDialogButtonOptions[]=[{value:'取消',action:()=>{}},
      {value:'默认',action:()=>{this.moveRecord(record,'');}}];
    this.entries.filter((r:VaultRecord)=>r.kind==='folder').forEach((folder:VaultRecord)=>{
      choices.push({value:folder.site,action:()=>{this.moveRecord(record,folder.id);}});
    });
    AlertDialog.show({title:'移动到密码库',message:'选择目标密码库。',buttons:choices});
  }
  async deleteFolder(folderId: string): Promise<void> {
    if (this.vault === null || this.busy || folderId.length === 0) { return; }
    if (this.entries.some((r:VaultRecord)=>r.kind!=='folder' && (r.folderId ?? '')===folderId)) {
      this.message='请先移动或删除这个密码库内的记录。'; return;
    }
    const vault=this.vault; const generation=this.generation; this.busy=true;
    const next=this.entries.filter((r:VaultRecord)=>r.id!==folderId);
    try { await vault.save(next); if (generation!==this.generation) { vault.lock(); return; }
      this.entries=next; this.selectedFolder=''; this.clearForm(); this.message='空密码库已删除。'; }
    catch (_) { this.message='删除密码库失败，请重试。'; } finally { this.busy=false; }
  }
  @Builder recordView(record: VaultRecord) {
    Column({ space: 5 }) {
      Text(record.site).fontSize(19).fontWeight(FontWeight.Bold).width('100%')
      Text('账号：' + record.username).width('100%')
      Text('密码：' + (this.revealedId === record.id ? record.password : '••••••••')).width('100%')
      Row({ space: 6 }) {
        Button(this.revealedId === record.id ? '隐藏' : '显示').onClick(() => { this.revealedId=this.revealedId === record.id ? '' : record.id; })
        Button('复制账号').onClick(() => { this.copyValue(record.username); })
        Button('复制密码').onClick(() => { this.copyValue(record.password); })
      }.width('100%')
      Row({ space: 12 }) {
        Button('移动').onClick(() => { this.chooseFolder(record); })
        Button('编辑').onClick(() => { this.editId=record.id; this.site=record.site; this.username=record.username;
          this.password=record.password; this.notes=record.notes; })
        Button('删除').onClick(() => { AlertDialog.show({ title:'删除记录？', message:'此操作无法撤销。',
          primaryButton:{value:'取消',action:()=>{}}, secondaryButton:{value:'删除',action:()=>{this.deleteEntry(record.id);}} }); })
      }.width('100%')
    }.padding(12).width('100%').backgroundColor('#F2F5F8').borderRadius(12)
  }
  build() {
    Scroll() {
      Column({ space: 12 }) {
        Text('我的密码库').fontSize(24).fontWeight(FontWeight.Bold)
        Text(this.message).fontSize(14).fontColor('#A33A2A').width('100%')
        if (!this.privacyReady) { Text('无法启用隐私窗口，密码库已停用。请检查系统权限。') }
        else if (!this.ready) { Text('正在打开…') }
        else if (this.restoring) {
          Text('恢复加密备份').fontSize(20)
          TextInput({placeholder:this.recoveryMode ? '恢复密钥' : '备份主密码',text:this.master}).type(InputType.Password).onChange((v:string)=>{this.master=v;})
          Button(this.recoveryMode ? '使用主密码' : '使用恢复密钥').onClick(()=>{this.recoveryMode=!this.recoveryMode;this.master='';})
          Button('确认替换并恢复').enabled(!this.busy).onClick(()=>{AlertDialog.show({title:'替换当前密码库？',message:'当前未备份的记录将被覆盖。',primaryButton:{value:'取消',action:()=>{}},secondaryButton:{value:'确认替换',action:()=>{this.restoreBackup();}}});})
          Button('取消恢复').onClick(()=>{this.restoreData='';this.restoring=false;this.master='';})
        } else if (!this.unlocked) {
          Text(!this.exists ? '创建密码库' : (this.recoveryMode ? '使用恢复密钥' : '解锁密码库')).fontSize(20)
          TextInput({placeholder: !this.exists ? '设置主密码，至少 10 个字符' : (this.recoveryMode ? '恢复密钥' : '主密码'), text:this.master})
            .type(InputType.Password).onChange((v: string) => { this.master=v; })
          if (!this.exists) { TextInput({placeholder:'再次输入主密码',text:this.masterConfirm}).type(InputType.Password).onChange((v:string)=>{this.masterConfirm=v;}) }
          Button(this.busy ? '处理中…' : (!this.exists ? '创建' : '解锁')).enabled(!this.busy).onClick(() => { this.authenticate(); })
          if (this.exists && this.fingerprintEnabled) { Button('指纹解锁').enabled(!this.busy).onClick(()=>{this.unlockFingerprint();}) }
          Button('运行加密自检').enabled(!this.busy).onClick(()=>{this.selfTest();})
          Button('运行恢复功能自检').enabled(!this.busy).onClick(()=>{this.recoverySelfTest();})
          Button('从备份恢复').enabled(!this.busy).onClick(()=>{this.selectBackup();})
          if (this.exists) { Button(this.recoveryMode ? '使用主密码' : '使用恢复密钥').enabled(!this.busy).onClick(() => { this.recoveryMode=!this.recoveryMode; this.master=''; }) }
        } else if (this.resetMode) {
          TextInput({placeholder:'输入新的主密码（至少 10 个字符）',text:this.master}).type(InputType.Password).onChange((v:string)=>{this.master=v;})
          TextInput({placeholder:'再次输入新主密码',text:this.masterConfirm}).type(InputType.Password).onChange((v:string)=>{this.masterConfirm=v;})
          Button(this.masterEnabled ? '更新主密码' : '设置主密码').enabled(!this.busy).onClick(()=>{this.resetPassword();})
          Button('取消').onClick(()=>{this.master='';this.masterConfirm='';this.resetMode=false;})
        } else {
          if (this.recoveryNotice.length > 0) {
            Text('请将以下恢复密钥抄写到安全位置：').fontWeight(FontWeight.Bold)
            Text(this.recoveryNotice).copyOption(CopyOptions.LocalDevice).fontSize(14)
            Button('已妥善记录').enabled(!this.busy).onClick(()=>{this.acknowledgeRecovery();})
          }
          Row({space:12}) {
            Button(this.settingsOpen ? '返回密码库' : '设置').onClick(()=>{this.settingsOpen=!this.settingsOpen;})
            if (this.masterEnabled) { Button('锁定密码库').onClick(()=>{this.lock();}) }
          }
          if (this.settingsOpen) {
            Text('安全设置').fontSize(20)
            Button('测试本机模式').enabled(!this.busy).onClick(()=>{this.localModeSelfTest();})
            Text(this.masterEnabled ? '主密码：已设置' : '主密码：未设置').width('100%')
            Button(this.masterEnabled ? '修改主密码' : '设置主密码').onClick(()=>{this.master=''; this.masterConfirm=''; this.resetMode=true;})
            if (this.masterEnabled) {
              Button('生成新的恢复密钥').enabled(!this.busy).onClick(()=>{AlertDialog.show({title:'生成新恢复密钥？',
                message:'旧密钥将不能解锁当前密码库；以前导出的备份仍需要它原来的密码或恢复密钥。',
                primaryButton:{value:'取消',action:()=>{}},secondaryButton:{value:'继续',action:()=>{this.regenerateRecovery();}}});})
            }
            Text(this.fingerprintEnabled ? '指纹解锁：已开启' : '指纹解锁：未开启').width('100%')
            if (this.fingerprintEnabled) {
              Button('关闭指纹解锁').enabled(!this.busy).onClick(()=>{this.disableFingerprint();})
            } else {
              Button('启用指纹解锁').enabled(!this.busy && this.masterEnabled).onClick(()=>{this.enableFingerprint();})
              if (!this.masterEnabled) { Text('先设置主密码，才能开启指纹解锁。').fontSize(14) }
            }
            Button('导出加密备份').enabled(!this.busy).onClick(()=>{this.exportBackup();})
            Button('从备份恢复').enabled(!this.busy).onClick(()=>{this.selectBackup();})
            if (!this.masterEnabled) { Text('当前数据绑定这台手机；请先设置主密码，再导出可在其他手机恢复的备份。').fontSize(14) }
          } else {
          Text('密码库').fontSize(20).width('100%')
          Text('各密码库共用相同的解锁方式和加密备份。').fontSize(14).width('100%')
          Button(this.selectedFolder === '' ? '✓ 默认' : '默认').onClick(()=>{this.selectedFolder='';this.clearForm();})
          ForEach(this.entries.filter((r:VaultRecord)=>r.kind==='folder'), (folder:VaultRecord)=>{
            Button(this.selectedFolder===folder.id ? '✓ ' + folder.site : folder.site)
              .onClick(()=>{this.selectedFolder=folder.id;this.clearForm();})
          }, (folder:VaultRecord)=>folder.id)
          TextInput({placeholder:'新密码库名称',text:this.folderName}).onChange((v:string)=>{this.folderName=v;})
          Button('创建密码库').enabled(!this.busy).onClick(()=>{this.createFolder();})
          if (this.selectedFolder.length > 0) {
            Button('删除当前空密码库').enabled(!this.busy).onClick(()=>{AlertDialog.show({title:'删除这个密码库？',
              message:'只能删除没有记录的密码库。',primaryButton:{value:'取消',action:()=>{}},
              secondaryButton:{value:'删除',action:()=>{this.deleteFolder(this.selectedFolder);}}});})
          }
          TextInput({placeholder:'搜索当前密码库',text:this.search}).onChange((v:string)=>{this.search=v;})
          ForEach(this.entries.filter((r:VaultRecord)=>r.kind!=='folder' && (r.folderId ?? '')===this.selectedFolder && r.site.toLowerCase().includes(this.search.toLowerCase())),
            (record:VaultRecord)=>{this.recordView(record)}, (record:VaultRecord)=>record.id)
          Text(this.editId.length > 0 ? '编辑记录' : '新增记录').fontSize(20)
          TextInput({placeholder:'网站或应用名称',text:this.site}).onChange((v:string)=>{this.site=v;})
          TextInput({placeholder:'账号',text:this.username}).onChange((v:string)=>{this.username=v;})
          TextInput({placeholder:'密码',text:this.password}).type(InputType.Password).onChange((v:string)=>{this.password=v;})
          TextInput({placeholder:'随机密码位数（1–128）',text:this.passwordLength}).type(InputType.Number)
            .onChange((v:string)=>{this.passwordLength=v;})
          Text('数字必含；可选择其他字符：').width('100%')
          Row({space: 6}) {
            Button(this.useLower ? '✓ 小写字母' : '小写字母').onClick(()=>{this.useLower=!this.useLower;})
            Button(this.useUpper ? '✓ 大写字母' : '大写字母').onClick(()=>{this.useUpper=!this.useUpper;})
          }
          Button(this.useSymbols ? '✓ 符号' : '符号').onClick(()=>{this.useSymbols=!this.useSymbols;})
          Text('符号范围：! @ # $ % * + ? _ -').fontSize(14).width('100%')
          Button('按位数生成随机密码').onClick(()=>{this.generatePassword();})
          TextInput({placeholder:'备注',text:this.notes}).onChange((v:string)=>{this.notes=v;})
          Row({space:12}) { Button('保存').enabled(!this.busy).onClick(()=>{this.addOrConfirm();}); Button('清空').onClick(()=>{this.clearForm();}) }
          }
        }
      }.width('100%').padding(20)
    }.width('100%').height('100%')
  }
}
