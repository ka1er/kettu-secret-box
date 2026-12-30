# 密钥盒（Secret Box）

> **当前版本**：`v0.1.0`（Kettu 商店 `@chunluren/secret-box`）｜**版本规则**：见 [RELEASING.md](./RELEASING.md)｜**更新日志**：见 [CHANGELOG.md](./CHANGELOG.md)｜**English**: [README.md](./README.md)

为 Kettu 提供原生掩码密钥输入卡片：收集密码、验证码、API 密钥和网页/路由器后台登录凭据，避免用户直接在聊天框粘贴明文。

## 核心能力

- **对话内嵌掩码输入框**：智能体调用 `secret_box__request_secret` 并输出 `secret-box` 卡片块后，Kettu 在桌面端与 Web 端直接渲染原生圆点打码表单，并同步显示在右侧 **密钥盒** 面板。
- **按会话严格隔离的 4 种交付方式**：
  1. `browser`（网页安全输入）：卡片明确展示目标站点域名，提交后凭据仅暂存于插件内存并锁定该目标域名与元素，唤醒会话后由 `use_secret(action="browser_type")` 确认落地页域名一致再安全输入到指定输入框并立即销毁句柄。
  2. `env`（工作区 `.env` 配置）：通过 Kettu 沙盒原生 `files.*` 接口更新工作区内的非符号链接 `.env`/`.env.*` 文件，带 `version` 乐观锁防覆盖及纯 JS 往返解析校验。
  3. `file`（临时凭据文件）：写入会话工作区内自带 `.gitignore`（`*`）保护的 `.kettu-secret-box/` 目录，并通过 `background.schedule` 到期自动清理（删除前先覆写为空串再调用 `files.delete`，确保不把明文送进系统废纸篓）。
  4. `ref`（内存凭据句柄）：不落盘，仅保留在插件内存中供当前会话消费，直至主动销毁或到期。
- **发送框快捷入口与状态栏提醒**：点击输入框工具栏的 🔒 按钮（`composer.action`）或打开右侧 **插件 › 密钥盒** 面板，即可随时填写待处理密钥或主动发送验证码/密码；输入框下方状态栏（`statusbar.item`）仅在当前会话有待填密钥、生效中临时密钥或清理重试时亮起提醒，平时自动隐藏。
- **纯 Tier 2 沙盒 · 零 `process.run` · 零网络权限**：不申请网络权限、不调用系统命令行、不依赖外部 Node.js，macOS / Linux / Windows 开箱即用。

## 平台与安全说明

- **macOS / Linux / Windows**：4 种模式均开箱即用，无需安装外部运行时。
- **移动端说明**：Kettu 插件卡片目前渲染于桌面端与 Web 端（`app.kettu.sh`），原生手机 App 中代码块会退化为文本显示。
- **临时文件说明**：Kettu Tier 2 的 `files.write` 不支持单独设置 POSIX `chmod` / Windows ACL，不需落盘的场景请优先选 `browser` 或 `ref` 模式，临时文件用完后应立即撤销销毁。

## 权限说明

- `tools`：向智能体注册 `request_secret` 与 `use_secret` 工具。
- `sessions.summary`：识别当前打开的会话，确保卡片与侧边面板按会话严格隔离。
- `sessions.control`：你提交表单后，向原会话发送不含明文的续跑消息（句柄、工作区相对路径或写入的键名）。
- `browser.control`：在 `use_secret(action="browser_type")` 时校验落地页域名并安全输入到你确认的网页输入框。
- `files.read` 与 `files.write`：仅在当前会话工作区内安全读写 `.env`/`.env.*`（检查符号链接并带乐观锁），以及管理自带 `.gitignore` 的 `.kettu-secret-box/` 临时文件并在删除前先清空内容。
- `background`：通过 `background.schedule` / `background.wake` 保证即使插件重载或 Kettu 重启，到期临时文件仍会自动清零删除。
