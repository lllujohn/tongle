# T08 — 报告隐私脱敏增强（`internal/redact`）

## 目标

完善 `internal/redact`，落实 README 四大原则第四条（“报告可以一键隐藏敏感信息，方便发到网上求助”）：在现有 IP/MAC 脱敏基础上，进一步隐藏 **Tailnet 专属域名、本机用户名路径、已知设备主机名**，同时严格保证：
1. **保留诊断价值**（网段分类、端口号、网卡名 `en0`/`utun6`/`WLAN`、DERP 区域代码 `hkg`、延迟毫秒数、版本号 `v0.1.0` 不能被误伤！）；
2. **JSON 脱敏后依然是 100% 合法可解析的 JSON**；
3. **幂等性**：`String(String(x)) == String(x)`。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/redact/redact.go`
- 修改：`internal/redact/redact_test.go`

> 兼容性要求：**保留现有 `redact.String(s string) string` 和 `redact.Bytes(b []byte) []byte` 函数签名不变**（`internal/cli/root.go` 正在调用它们）。你可以新增 `Redactor` 结构体（例如 `New(extraSecrets ...string)`）供后续按本机主机名定制脱敏，并让包级 `String`/`Bytes` 调用默认 `Redactor`。

## 需要补充的脱敏规则

1. **Tailscale MagicDNS 域名**：
   - 形如 `yuehan-mbp.tail1a2b3c.ts.net` 或 `desktop-463i93p.yak-bebop.ts.net.`
   - 替换为 `<设备>.<tailnet>.ts.net`（保留 `.ts.net` 后缀，让看帖帮忙排错的人一眼知道这是 MagicDNS 域名！）；
   - 注意不要误伤配置建议里的通配符 `+.ts.net` 或 `*.ts.net`！
2. **操作系统本地用户目录路径**：
   - macOS：`/Users/<用户名>/...` → `/Users/<user>/...`（排除 `/Users/Shared`）
   - Linux：`/home/<用户名>/...` → `/home/<user>/...`
   - Windows：`C:\Users\<用户名>\...`（及 JSON 转义后的 `C:\\Users\\<用户名>\\...`，不区分盘符大小写）→ `C:\Users\<user>\...`（及对应双反斜杠，**千万注意别把 JSON 字符串里的 `\\` 破坏成非法转义 `\<`！**）
3. **本机主机名动态脱敏（可选自动获取 + 显式传入）**：
   - 支持 `WithHostnames(names ...string)`（忽略长度 `< 3` 或等于常见通用词如 `localhost`、`mac`、`win`、`ipad` 的短词，不区分大小写替换为 `<主机名>`）；
4. **IPv4 CIDR 前缀与端口完整保留**：
   - 例如 `10.20.3.4/22` → `10.x.x.x/22`（保留 `/22` 对判断子网大小至关重要）；
   - 例如 `114.214.1.2:41641` → `<公网IPv4>:41641`（保留 `:41641` 对判断 STUN 端口是否变化至关重要）；
   - **例外白名单（不脱敏！）**：
     - 文档/修复建议里的网段字面量：`100.64.0.0/10`、`198.18.0.0/15`、`0.0.0.0/0`、`0.0.0.0/1`、`128.0.0.0/1`、`64.0.0.0/2`、`fd7a:115c:a1e0::/48`！
     - **非常重要**：检查现有 `redact.go`！目前 `100.64.0.0/10` 会被替换成 `100.x.x.x/10`——这会把 `Fix` 里的 Clash 配置代码片段 `100.64.0.0/10` 改坏，导致用户复制进 Clash 报错！请在本次任务中修复这一点：知名的路由网段基地址（`100.64.0.0`、`0.0.0.0`、`128.0.0.0`、`64.0.0.0`、`255.255.255.255`、带掩码时的网络地址如 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`）原样保留！
     - 公共测试 DNS：`2400:3200::1`、`2402:4e00::`、`100.100.100.100`、`127.0.0.1` 原样保留。

## 单元测试要求（`redact_test.go`）

1. 原有测试继续通过；
2. 验证配置片段中的 `100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`+.ts.net`、`64.0.0.0/2` **不会被破坏**，而真实设备地址 `100.101.1.2`、`fd7a:115c:a1e0::1234` **会被脱敏**；
3. 验证 MagicDNS `yuehan-mbp.tail9988.ts.net.` → `<设备>.<tailnet>.ts.net.`；
4. 验证 JSON 报告（含 Windows 双反斜杠路径 `"C:\\Users\\yuehan\\test"`、中文主机名 `"约翰的-MacBook-Pro"`、IPv6、MAC）经过 `Bytes()` 脱敏后，`json.Unmarshal` 仍然 `err == nil`；
5. 验证幂等性：对所有测试样例执行两次 `String`，结果完全不变。

## 验收清单

- [x] `make check` 全绿
- [x] Clash 修复配置里的 CIDR 在 `--redact` 模式下仍可直接复制使用
- [x] JSON 脱敏不破坏转义字符与语法结构

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/redact/redact.go`、`internal/redact/redact_test.go`
- 已知限制：带空格的 Windows 用户名路径未做空格后截断保护（但通常中文/英文用户名不含空格时完全精准）。
- 待真机验证点：在真实 `tongle diagnose --json --redact` 输出上验证 MagicDNS、本机路径与 Clash 排除配置片段共同出现时的脱敏效果。
