# 审计日志与端口转发的已知问题

审查基线为 `d32a2b1`。第一项已用仓库现有测试在 Windows 上复现，其余三项来自源码检查，仍待运行验证。

## Windows 并发写入可能导致审计链断裂

CLI 和 MCP 进程可以共用一份审计日志。每个 `Logger` 有自己的互斥锁；在 Windows 上，`lockFile` 直接返回。两个写入者可能同时读到相同的日志末尾，各自用同一个前序哈希追加记录。随后 `ssha audit verify` 会报告断链。

仓库已有的 `TestConcurrentAppendsKeepChain` 用两个独立的 `Logger` 各写 25 条记录，预期全部 50 条通过校验。在 Windows 上执行以下测试，退出码为 1，校验器在第 2 条记录报告 `broken chain`。

```powershell
go test ./internal/audit -run '^TestConcurrentAppendsKeepChain$' -count=1
```

相关实现见 [Windows 使用的锁](internal/audit/lock_other.go)、[Logger.Append](internal/audit/audit.go) 和[并发写入测试](internal/audit/audit_test.go)。

## 转发审计的结构化地址遗漏脱敏

启用 `redact_output` 后，`Broker.AuditQuery` 会对返回给调用方的命令、路径、原因和输出应用脱敏规则。转发记录另有 `Forward.Listen`、`Forward.Destination` 和 `Forward.Peer` 三个字段，同一条规则在这些字段里不会生效。`ssh_audit` 会将这些值放进结构化响应。

验收时应检查查询结果中匹配规则的转发地址已经替换，同时确认磁盘上的审计原文仍能通过哈希校验。相关实现见[审计查询](internal/broker/broker.go)、[转发记录](internal/broker/forward.go)和 [MCP 响应](internal/mcpsrv/server.go)。

## 限定主机范围的审计查询可能漏掉最近一条可见记录

`scoped.AuditQuery` 先让底层查询截取最近 `limit` 条匹配记录，再按令牌的主机范围过滤。假设令牌只能查看主机 A，A 有一条记录，之后主机 B 又产生一条。此时不指定主机、只请求最近一条，查询会返回空列表，预期结果是 A 的那条记录。

应在授权范围内计算数量限制，并保留现有查询的时间顺序。相关实现见[令牌范围过滤](internal/mcpsrv/scope.go)和[日志数量限制](internal/audit/audit.go)。

## 转发中途读写失败可能未计入失败审计

`copyAndHalfClose` 只保留 `io.Copy` 的字节数。拨号成功后若数据复制遇到读写错误，`ForwardSession.recordConnection` 收到的事件仍可能没有错误原因，这条记录也就不会出现在 `ssha audit ls --failed` 中。

验收需区分两种情况：正常半关闭后仍可收完响应；异常中断时保留已传字节数并记录失败原因。相关实现见[双向复制](internal/forward/forward.go)和[连接审计](internal/broker/forward.go)。
