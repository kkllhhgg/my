@Entry
@Component
struct Index {
  build() {
    Column({ space: 18 }) {
      Text('密码库开发版').fontSize(28).fontWeight(FontWeight.Bold)
      Text('此版本仅用于验证鸿蒙构建流程。').fontSize(18)
      Text('密码管理、加密存储和恢复功能尚未接入。请不要在此版本输入真实密码。').fontSize(16)
    }
    .width('100%')
    .height('100%')
    .padding(24)
    .justifyContent(FlexAlign.Center)
  }
}
