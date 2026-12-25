# AdGuard-Rules

AdGuard 广告过滤规则合集，每日自动更新。

> 本项目仅作个人学习存档使用，无开源许可证，禁止二次分发、爬取、转载。

## 规则统计

| 规则文件 | 说明 | 规则数量 | 下载链接 |
| :--- | :--- | :--- | :--- |
| adguard_rules.txt | AdGuard DNS 格式完整规则集，适用于 AGHForRoot / AdGuard Home | 3743774 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/adguard_rules.txt) |
| hosts_rules.txt | Hosts 格式，适用于 bindhosts 等 Magisk 模块 | 261353 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/hosts_rules.txt) |
| hosts_rules_dedup.txt | 去重版，去掉 AdGuard 已覆盖域名，可搭配 adguard_rules.txt 使用 | 9949 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/hosts_rules_dedup.txt) |
| adguard_lite.txt | AdGuard 格式精简版（仅广告过滤） | 246954 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/adguard_lite.txt) |
| hosts_lite.txt | Hosts 格式精简版（仅广告过滤） | 115025 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/hosts_lite.txt) |
| hosts_lite_dedup.txt | 去重版精简 Hosts，可搭配 adguard_lite.txt 使用 | 10092 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/hosts_lite_dedup.txt) |
| whitelist.txt | 收录的白名单域名，按需导入即可放行 | 129 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/whitelist.txt) |
| blacklist.mrs | Mihomo MRS 二进制黑名单（sources_mrs.txt + 自定义黑名单，behavior: domain） | 256231 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/blacklist.mrs) |
| whitelist.mrs | Mihomo MRS 二进制白名单（对应 whitelist.txt，behavior: domain） | 128 | [点击下载](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/whitelist.mrs) |

⏰ 最后更新: 2026-12-25 21:51:04

## Mihomo MRS 二进制规则集

除 `.txt` 规则外，每日构建还会输出 Mihomo（Clash.Meta）原生二进制规则集（`behavior: domain`、`format: mrs`，zstd 压缩）：

- `blacklist.mrs`：由 `sources/sources_mrs.txt` 中的远程源与 `custom-rules/` 下的自定义黑名单合并去重生成。
- `whitelist.mrs`：由 `whitelist.txt` 对应的白名单规则生成（`@@||domain^` 转为 `+.domain`，覆盖根域与子域名）。
- 在 Release 页可下载：`https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/blacklist.mrs` 与 `whitelist.mrs`。
- 本地重新构建需要官方 `mihomo` 命令（可用环境变量 `MIHOMO_BIN` 指定路径）；未安装时会自动下载固定版本到 `cache/tools/mihomo/`。

配置示例（MRS 规则集不内置例外语法，请将白名单规则集放在黑名单之前命中 `DIRECT`）：

```yaml
rule-providers:
  mrs-whitelist:
    type: http
    behavior: domain
    format: mrs
    url: https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/whitelist.mrs
    path: ./ruleset/mrs-whitelist.mrs
    interval: 86400
  mrs-blacklist:
    type: http
    behavior: domain
    format: mrs
    url: https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/blacklist.mrs
    path: ./ruleset/mrs-blacklist.mrs
    interval: 86400

rules:
  - RULE-SET,mrs-whitelist,DIRECT
  - RULE-SET,mrs-blacklist,REJECT
```
