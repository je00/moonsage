`*/rules.pf` 是旧版外部断网保护脚本根据同目录夹具生成的规则文本。
`TestRulesMatchLegacy` 读取 `args`、`allow.conf` 和 `state/`，逐字比对新旧输出，允许 DHCP 广播限制这一行不同。
地址都是测试值（203.0.113.0/24、moonsage.test）。
