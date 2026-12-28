# 到点 · SSLCert

> 给群晖 DSM 7 的 SSL 证书自动续期套件 —— DNS-01 验证，泛域名 / 多域名，到期自己换新并写回 DSM 默认证书。

**不用 Docker，不用 Node.js，不占 80/443 端口。** 只用 DSM 自带的 python3 / bash / curl / openssl；acme.sh 和 DNS 脚本都打包在套件里，离线也能安装。

## 功能

- **DNS-01 验证**：在 DNS 平台自动写 TXT 记录完成验证，不占用 80/443 端口，不需要公网映射
- **泛域名 + 多域名**：`*.example.com` 和 `example.com` 可以一起签，也可以多个域名写在一起
- **DNS 平台**：阿里云 DNS、Cloudflare、DNSPod、腾讯云 DNSPod、华为云 DNS
- **签发机构**：Let's Encrypt（默认）、ZeroSSL
- **自动续期**：每 12 小时检查一次，到期前 30 天自动续期（阈值可改）
- **自动部署**：通过 DSM 官方证书 API 导入 → 设为默认证书 → 把服务映射（DSM 桌面、FTPS、KMIP 等）切到新证书 → 自动重载 nginx
- **生效校验 + 回滚**：部署后从 5001 端口读回线上证书比对，不符就自动回滚上一张
- **Web 管理页**（端口 6699）：首次配置引导、到期倒计时、指纹 / 序列号、日志、手动「立即续期」、改配置

## 安装

1. 在 [Releases](https://github.com/FreeJ233/sslcert-spk/releases) 或 `dist/` 里下载对应架构的 spk：
   - `sslcert_1.0.0-7_x86_64.spk` —— x86_64 机型（Intel / AMD）
   - `sslcert_1.0.0-7_armv8.spk` —— armv8 机型（ARM 64 位）
2. 套件中心 → 右上「设置」→ 常规 → 信任级别 → 改成「任何发行者」（第三方套件必须）
3. 套件中心 → 手动安装 → 选中 spk
4. 安装完成后，在 DSM 主菜单点「到点」，用 administrators 组里的 DSM 账号登录

环境要求：DSM 7.0 及以上（系统自带 python3）；不需要 Docker、不需要额外套件。

## 使用

1. **首次配置引导**（3 步）
   - ① 域名（回车添加，支持 `*.example.com` 泛域名）、联系邮箱、签发机构
   - ② 选 DNS 平台，填凭据 → 点「测试凭据」，通过才能下一步
   - ③ 确认摘要，勾选「签发后设为 DSM 默认证书 / 打开自动续期」→ 开始签发
2. **仪表盘**：剩余天数、有效期标尺、域名 / 签发机构 / 指纹，下方是日志和两个开关
   - 「立即续期」：手动触发一次续期
   - 「改配置」：回到引导修改域名 / 凭据等（左上角「← 返回仪表盘」可以不做修改直接回来）
3. 之后每 12 小时自动检查，到期前 30 天自动换新。

管理页地址：`http://<NAS-IP>:6699/`（主菜单图标也指向它）。

## 说明

- **为什么登录要输 DSM 管理员账号**：第三方套件在 DSM 上以包用户 `sslcert` 运行，不能提权；所以部署证书走 DSM 的 Web API（`SYNO.Core.Certificate` 导入 → 设默认 → `SYNO.Core.Certificate.Service` 迁服务映射，DSM 自己重载 nginx）。登录后账号密码用 AES-256-CBC 加密存在本机（`etc/`，日志不打印），续期时使用。
- **凭据存储**：DNS 平台凭据同样本地加密保存（`etc/config.json`，权限 600），日志不打印。
- **权限建议**：阿里云建议用 RAM 子账号只给 `AliyunDNSFullAccess`；Cloudflare 用 `Zone.DNS:Edit` 的 Token；不要用主账号的完整权限。

## 目录结构

```
build.py            构建脚本：python3 build.py → dist/*.spk
src/
  app/server.py     后端：HTTP API + 静态页面 + 续期调度 + 签发/部署任务（python3 标准库）
  app/web/          管理页（index.html / styles.css / app.js / 字体子集）
  app/acme/         acme.sh + dnsapi 脚本（内置，离线可用）
  ui/               主菜单图标与 config（端口 6699）
  scripts/          DSM 套件脚本（preinst / postinst / start-stop-status …）
  conf/privilege    套件权限：以包用户运行
  PACKAGE_ICON.PNG / PACKAGE_ICON_256.PNG
dist/               打好的 spk
```

## 构建

```bash
python3 build.py     # 需要 python3；生成 dist/sslcert_<VERSION>_{x86_64,armv8}.spk
```

## 自动同步上游

`.github/workflows/upstream-sync.yml` 每月检查一次上游（北京时间每月 2 号 03:23）
[acmesh-official/acme.sh](https://github.com/acmesh-official/acme.sh) 的 master：

- 上游有变化 → 把 `acme.sh`、`dnsapi/`、`deploy/synology_dsm.sh` 同步进 `src/app/acme/`
  → 递增 `build.py` 里的 `VERSION` → 打包 x86_64 / armv8 两个 spk
  → 提交 + 打 tag（`v<版本>`）+ 发布 Release（附件为两个 spk）
- 上游没变化 → 什么都不做
- 也可以在 Actions 页面手动触发（workflow_dispatch）：
  - `force` 勾选：即使上游没变化也重新打包发布
  - `dry_run` 勾选：只跑同步 + 打包，不提交、不发布

## 致谢 / 许可

- [acme.sh](https://github.com/acmesh-official/acme.sh)（GPL-3.0）—— ACME 客户端，随包内置，`src/app/acme/LICENSE.md` 为其许可
- 本项目其余代码：[MIT](LICENSE)
