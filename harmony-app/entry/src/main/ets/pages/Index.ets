import { common } from '@kit.AbilityKit';
import { Vault, VaultRecord } from '../vault/Vault';

@Entry
@Component
struct Index {
  @State ready: boolean = false;
  @State exists: boolean = false;
  @State unlocked: boolean = false;
  @State busy: boolean = false;
  @State recoveryMode: boolean = false;
  @State resetMode: boolean = false;
  @State recoveryNotice: string = '';
  @State master: string = '';
  @State search: string = '';
  @State site: string = '';
  @State username: string = '';
  @State password: string = '';
  @State notes: string = '';
  @State editId: string = '';
  @State entries: VaultRecord[] = [];
  @State message: string = '开发测试版：请勿输入真实密码。';
  private vault: Vault | null = null;
  private generation: number = 0;
  private onBackground = (): void => { this.lock(); };

  async aboutToAppear(): Promise<void> {
    const context = getContext(this) as common.UIAbilityContext;
    context.eventHub.on('vault-background', this.onBackground);
    try { this.vault = await Vault.open(context); this.exists = this.vault.hasVault(); this.ready = true; }
    catch (_) { this.message = '无法打开本地存储，请重新启动应用。'; }
  }
  aboutToDisappear(): void {
    (getContext(this) as common.UIAbilityContext).eventHub.off('vault-background', this.onBackground);
    this.lock();
  }
  lock(): void {
    this.generation++;
    if (this.vault !== null) { this.vault.lock(); }
    this.unlocked = false; this.master = ''; this.entries = []; this.search = '';
    this.clearForm(); this.recoveryNotice = ''; this.resetMode = false;
  }
  clearForm(): void { this.site=''; this.username=''; this.password=''; this.notes=''; this.editId=''; }
  async authenticate(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault = this.vault;
    const generation = this.generation;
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
        this.resetMode = this.recoveryMode; this.recoveryMode = false;
        this.message = this.resetMode ? '请输入新主密码并重设。' : '已解锁。开发测试版，请勿保存真实密码。';
      }
      this.master = '';
    } catch (_) { this.message = this.exists ? '解锁失败：密码或恢复密钥不正确，或数据损坏。' : '创建失败：主密码至少需要 10 个字符。'; }
    finally { this.busy = false; }
  }
  async resetPassword(): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const generation = this.generation; this.busy = true;
    try {
      await this.vault.resetPassword(this.master);
      if (generation !== this.generation) { this.vault.lock(); return; }
      this.master=''; this.resetMode=false; this.message='主密码已重设。';
    } catch (_) { this.message='重设失败：主密码至少需要 10 个字符。'; }
    finally { this.busy=false; }
  }
  async saveEntry(replaceId: string): Promise<void> {
    if (this.vault === null || this.busy || this.site.trim().length === 0) { this.message='请输入网站或应用名称。'; return; }
    const vault = this.vault; const generation = this.generation;
    const record: VaultRecord = { id: replaceId.length > 0 ? replaceId : Vault.newId(), site: this.site.trim(),
      username: this.username, password: this.password, notes: this.notes };
    let next: VaultRecord[] = this.entries.filter((item: VaultRecord) => item.id !== replaceId);
    next.push(record); this.busy = true;
    try { await vault.save(next); if (generation !== this.generation) { vault.lock(); return; }
      this.entries = next; this.clearForm(); this.message='已保存。'; }
    catch (_) { this.message='保存失败，请重试。'; } finally { this.busy=false; }
  }
  addOrConfirm(): void {
    if (this.site.trim().length === 0) { this.message='请输入网站或应用名称。'; return; }
    if (this.editId.length > 0) { this.saveEntry(this.editId); return; }
    const matches = this.entries.filter((r: VaultRecord) => r.site.toLowerCase() === this.site.trim().toLowerCase());
    if (matches.length === 0) { this.saveEntry(''); return; }
    AlertDialog.show({ title: '发现相同网站或应用', message: '新增会保留已有记录；如需替换，请先点击对应记录的“编辑”。',
      primaryButton: { value: '取消', action: () => {} },
      secondaryButton: { value: '新增记录', action: () => { this.saveEntry(''); } } });
  }
  async deleteEntry(id: string): Promise<void> {
    if (this.vault === null || this.busy) { return; }
    const vault = this.vault; const generation = this.generation; this.busy=true;
    const next = this.entries.filter((r: VaultRecord) => r.id !== id);
    try { await vault.save(next); if (generation !== this.generation) { vault.lock(); return; }
      this.entries=next; this.message='已删除。'; }
    catch (_) { this.message='删除失败。'; } finally { this.busy=false; }
  }
  @Builder recordView(record: VaultRecord) {
    Column({ space: 5 }) {
      Text(record.site).fontSize(19).fontWeight(FontWeight.Bold).width('100%')
      Text('账号：' + record.username).width('100%')
      Text('密码：••••••••').width('100%')
      Row({ space: 12 }) {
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
        Text('本地密码库 · 开发测试版').fontSize(24).fontWeight(FontWeight.Bold)
        Text(this.message).fontSize(14).fontColor('#A33A2A').width('100%')
        if (!this.ready) { Text('正在打开…') }
        else if (!this.unlocked) {
          Text(!this.exists ? '创建密码库' : (this.recoveryMode ? '使用恢复密钥' : '解锁密码库')).fontSize(20)
          TextInput({placeholder: !this.exists ? '设置主密码，至少 10 个字符' : (this.recoveryMode ? '恢复密钥' : '主密码'), text:this.master})
            .type(InputType.Password).onChange((v: string) => { this.master=v; })
          Button(this.busy ? '处理中…' : (!this.exists ? '创建' : '解锁')).enabled(!this.busy).onClick(() => { this.authenticate(); })
          if (this.exists) { Button(this.recoveryMode ? '使用主密码' : '使用恢复密钥').enabled(!this.busy).onClick(() => { this.recoveryMode=!this.recoveryMode; this.master=''; }) }
        } else if (this.resetMode) {
          TextInput({placeholder:'输入新的主密码（至少 10 个字符）',text:this.master}).type(InputType.Password).onChange((v:string)=>{this.master=v;})
          Button('重设主密码').enabled(!this.busy).onClick(()=>{this.resetPassword();})
          Button('锁定').onClick(()=>{this.lock();})
        } else {
          if (this.recoveryNotice.length > 0) {
            Text('请将以下恢复密钥抄写到安全位置：').fontWeight(FontWeight.Bold)
            Text(this.recoveryNotice).textCopyOptions(CopyOptions.LocalDevice).fontSize(14)
            Button('已妥善记录').onClick(()=>{this.recoveryNotice='';})
          }
          Button('锁定密码库').onClick(()=>{this.lock();})
          TextInput({placeholder:'搜索网站或应用',text:this.search}).onChange((v:string)=>{this.search=v;})
          ForEach(this.entries.filter((r:VaultRecord)=>r.site.toLowerCase().includes(this.search.toLowerCase())),
            (record:VaultRecord)=>{this.recordView(record)}, (record:VaultRecord)=>record.id)
          Text(this.editId.length > 0 ? '编辑记录' : '新增记录').fontSize(20)
          TextInput({placeholder:'网站或应用名称',text:this.site}).onChange((v:string)=>{this.site=v;})
          TextInput({placeholder:'账号',text:this.username}).onChange((v:string)=>{this.username=v;})
          TextInput({placeholder:'密码',text:this.password}).type(InputType.Password).onChange((v:string)=>{this.password=v;})
          Button('随机生成密码').onClick(()=>{this.password=Vault.generateSecret();})
          TextInput({placeholder:'备注',text:this.notes}).onChange((v:string)=>{this.notes=v;})
          Row({space:12}) { Button('保存').enabled(!this.busy).onClick(()=>{this.addOrConfirm();}); Button('清空').onClick(()=>{this.clearForm();}) }
        }
      }.width('100%').padding(20)
    }.width('100%').height('100%')
  }
}
