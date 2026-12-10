import { UIAbility } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';

export default class EntryAbility extends UIAbility {
  onForeground(): void { this.context.eventHub.emit('vault-foreground'); }
  onBackground(): void { this.context.eventHub.emit('vault-background'); }
  onWindowStageCreate(stage: window.WindowStage): void {
    AppStorage.setOrCreate<boolean>('privacyReady', false);
    try {
      const mainWindow = stage.getMainWindowSync();
      mainWindow.setWindowPrivacyMode(true).then(() => {
        AppStorage.setOrCreate<boolean>('privacyReady', true);
        stage.loadContent('pages/Index');
      }).catch(() => { stage.loadContent('pages/Index'); });
    } catch (_) { stage.loadContent('pages/Index'); }
  }
}
