# 契约变更申请单（CHANGE_REQUESTS）

执行模型在开发 `T01`–`T10` 时，如果发现契约文件（`internal/finding`、`internal/engine`、`internal/platform/platform.go`、`internal/netx`、`internal/sysexec`）缺少必要字段、函数或第三方依赖，**禁止自行修改契约文件**，请在本文件末尾按下面格式登记并停下等待总工程师裁决。

---

## 申请模板

```markdown
### CR-001（来自任务 Txx）
- **状态**：待裁决 / 已批准 / 已驳回
- **涉及契约文件**：`internal/...`
- **变更内容**：想增加/修改什么签名或字段
- **原因**：为什么现有契约无法在任务负责的文件内解决
- **影响范围**：是否影响其他任务或 JSON `schema_version`
- **总工批复**：（留空）
```

---

*当前暂无未决变更申请。*
