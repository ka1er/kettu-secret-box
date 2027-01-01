# 更新日志（Changelog）

本文件记录 `Secret Box / 密钥盒`（`kettu-secret-box`）的每一次可交付版本变更。
日常开发与未发布改动记在 `## [Unreleased]` 下；发版规则见 [RELEASING.md](./RELEASING.md)。

## [Unreleased]

## [0.1.1] - 2027-01-01

### 新增
- 发送框快捷按钮（`composer.action`）：输入框工具栏新增 🔒 入口，一键打开当前会话的 **密钥盒** 面板。
- 输入框下方状态栏提醒（`statusbar.item`）：按会话严格隔离，实时显示待填密钥、生效中临时密钥或待重试清理状态，空闲时自动隐藏，点击直达密钥盒面板。

### 修复
- 修正 `.env` 写入前对大文件分片读取的判定字段（由误用的 `readRes.more` 改为 `PluginFilePart.nextOffset != null`），避免超过单次读取上限的 `.env` 绕过截断保护，并消除 TypeScript 类型检查报错。

## [0.1.0] - 2026-12-30

### 新增
- 原生掩码密钥输入卡片（`secret-box` 代码块视图）与右侧 **密钥盒** 面板，支持智能体按需请求与用户主动推送。
- 按会话严格隔离的 4 种交付模式：
  - `browser`（网页安全输入）：锁定目标站点来源与元素 ref，输入前校验落地页来源并立即销毁句柄。
  - `env`（工作区 `.env` 配置）：通过 Kettu 沙盒 `files.*` 接口更新非符号链接 `.env` / `.env.*`，带 `version` 乐观锁与纯 JS 往返解析校验。
  - `file`（临时凭据文件）：写入自带 `.gitignore` 的 `.kettu-secret-box/` 目录，到期或主动撤销前先覆写为空串再删除。
  - `ref`（内存凭据句柄）：纯内存会话句柄，不落盘。
- 配套 `skills/secret-box/SKILL.md` 使用规程、中英文说明文档与 512×512 插件图标（`assets/icon.png`）。
- 纯 Tier 2 沙盒实现（零 `process.run`、零网络权限、零外部运行依赖），并补齐 `node --test` 自动化测试与类型检查。
