到点 · SSLCert v1.0.0-7 —— 首个公开版本

## 功能
- DSM 7 原生套件（包名 sslcert，显示名「到点」）：DNS-01 申请 Let's Encrypt / ZeroSSL 证书，支持泛域名、多域名
- DNS 平台：阿里云 DNS、Cloudflare、DNSPod、腾讯云 DNSPod、华为云 DNS
- 自动续期：每 12 小时检查一次，到期前 30 天自动续
- 自动部署：走 DSM 官方证书 API 导入 → 设为默认证书 → 迁服务映射 → 自动重载 nginx；读回校验失败自动回滚
- Web 管理页（端口 6699）：首次配置引导、到期倒计时、日志、手动「立即续期」
- 离线可用：acme.sh 与 dnsapi 已内置，不依赖 Docker / Node.js

## 本版调整
- 管理页端口 6601 → 6699
- 从仪表盘「改配置」进入引导后，新增「← 返回仪表盘」按钮（不修改也可以直接回来）

## 安装
1. 套件中心 → 设置 → 常规 → 信任级别 → 任何发行者
2. 套件中心 → 手动安装 → 选对应架构的 spk
3. 装完在 DSM 主菜单点「到点」，用 administrators 组的 DSM 账号登录

## 下载
| 架构 | 文件 | SHA-256 |
|---|---|---|
| x86_64 | sslcert_1.0.0-7_x86_64.spk | 4eb59b5e35b6a01ff00380d6a37619ee5cc70337b24d9bdc00ef8c974dcef69b |
| armv8 | sslcert_1.0.0-7_armv8.spk | b7e17a8313fd03ca08b55d9a053ea117aa1108c71bac0cd3792ddb85b0d531bd |
