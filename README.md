# 鸿蒙密码管理器：加密核心验证版

本目录不是鸿蒙应用，没有 HAP 安装包，也没有经过安全审计或真机测试。**不要输入或保存真实密码。**

这里实现了独立的 Python 加密核心原型，用于验证设计：使用 scrypt 派生密钥、AES-256-GCM 认证加密、独立随机数据密钥、主密码及恢复密钥分别包裹数据密钥。支持记录新增、替换、删除、同名查找、加密备份，以及通过恢复密钥解锁备份并重设主密码。备份是生成时的快照，之后的变动需要重新备份。恢复密钥及备份需要各自安全保管。

运行验证：在具备 Python 及 cryptography 的环境中执行 `python -m unittest discover -s 测试 -v`。

未完成：鸿蒙 ArkTS 应用及可安装签名包、系统生物识别安全绑定、后台锁定、剪贴板保护、导入备份时的交互确认、重复记录交互、跨应用自动保存、鸿蒙系统 SDK 接口兼容和设备测试。此原型不能替代系统密码保险箱。

当前电脑未发现 DevEco Studio、鸿蒙 SDK 或 hdc；实现和验证鸿蒙应用需要安装官方开发工具、配置签名并连接目标手机。自动填充扩展能否由普通第三方开发者配置，需要结合当前 SDK 文档、签名权限和真机检验，不能假定可用。

## GitHub Actions 构建框架

`harmony-app/` 是最小鸿蒙项目骨架，页面明确提示不具备密码管理功能；它**没有接入 Python 原型**。`.github/workflows/build.yml` 会运行原型测试、尝试使用第三方 `ErBWs/setup-ohos@v2` 配置鸿蒙工具链，并构建未签名 HAP，上传为 workflow artifact。SDK 获取、版本兼容及构建是否成功必须以实际 CI 结果为准；当前没有连接 GitHub 仓库，尚未运行过该工作流。

将此目录作为 GitHub 仓库根目录上传，确保 `.github/workflows/build.yml` 位于仓库根目录。在 GitHub 的 Actions 中运行 “Build HarmonyOS scaffold”，从工作流产物下载 `harmony-scaffold-unsigned`。未签名 HAP 不能直接安装到手机。

真机安装需要华为开发者账号、HarmonyOS 调试证书、设备 UDID 和包含该设备的调试 Profile；参阅华为文档 https://developer.huawei.com/consumer/en/doc/doccenter-deveco-studio/ide-command-line-building-app/ 。不要将私钥、证书密码或真实密码提交到仓库。现在的工作流刻意不接触签名密钥；签名应在确定可靠工具链和账户材料后单独配置。
