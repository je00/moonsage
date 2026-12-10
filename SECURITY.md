# 安全策略 / Security Policy

## 报告安全漏洞 / Reporting a Vulnerability

**请勿在公开 Issue 或 Pull Request 中披露未修复的安全漏洞。**

如果你在 MoonSage 服务端、管理面板、防火墙/SSH 事务、`moonsaged` 守护进程、设备配对或发布校验流程中发现安全隐患，请通过以下私密渠道报告：

- **GitHub Security Advisories（推荐）**：前往 <https://github.com/je00/moonsage/security/advisories/new> 提交私密安全报告。

**Please do not report security vulnerabilities in public issues or pull requests.**

Report vulnerabilities privately through GitHub Security Advisories at <https://github.com/je00/moonsage/security/advisories/new>.

提交报告时请尽量包含：
- 受影响的组件、版本或提交号；
- 复现步骤或最小验证用例；
- 潜在影响评估（权限提升、凭据泄露、防火墙绕过、远程代码执行等）。

维护者（`je00`）将在收到报告后尽快确认并协同安排修复与披露时间。

## 安全范围 / Scope

重点关注的安全边界包括：
- 服务端权限分离（管理网页非 root 进程、root 管理代理与降权线路上报口）；
- 设备配对、档案认证码与敏感资源领取流程；
- SSH 迁移/加固与 nftables 防火墙自动回滚事务；
- `moonsaged` 本地控制口权限校验、断网保护规则与客户端安装包校验。

## 隐私提醒 / Privacy Reminder

在提交普通 Bug 报告或日志时，**请务必脱敏**，切勿附带：
- 服务器真实公网 IP 或非公开域名；
- AWG 私钥/预共享密钥、SSH 私钥、管理员密码或加密备份口令；
- 完整订阅链接、机场 URL、DDNS API Token 或加密备份文件。
