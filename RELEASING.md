# 发版规则

- 版本号唯一来源：`plugin.json` 的 `version`（`package.json` 不维护 `version`，不另建 `VERSION` 文件）
- 版本格式：`vMAJOR.MINOR.PATCH`（`plugin.json` 内不带 `v`），测试版加 `-beta.N`
- 只有 `main` 分支通过 `node --test`、`npm run check`、`marketplace_check` 与本机热重载自测后，才改版本号、打 tag 和发 Release
- 日常迭代只 commit 并记入 `CHANGELOG.md` 的 `## [Unreleased]`；经确认发版时再更新 `CHANGELOG.md` 目标版本号与日期，GitHub Release 说明固定三段写“新增 / 修复 / 注意”
- Kettu 商店发布与 GitHub Release 同步推进：通过 `marketplace_check` 后调用 `marketplace_publish` 提交新版本（附简短变更说明）
