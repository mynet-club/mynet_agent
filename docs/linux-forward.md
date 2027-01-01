# Linux 出口与宿主机 FORWARD 链

MyNet 的 NAT 表负责地址转换。另一个 nftables 基础链的默认 drop 仍会阻止转发。先运行 `mynet firewall doctor --json`。出现 `forward_error` 时，核对当前节点的组网地址、实际隧道设备、默认出口，以及宿主机规则中的接口名。诊断只对可确定的简单接口规则报告不匹配。包含跳转、集合或复杂条件的策略需要结合计数检查。

## 选择托管转发

适用于使用 `table inet filter` 的通用 Linux 单出口网关。管理员须确认现有访问控制允许该转发，并为 MyNet 保留独立普通链 `mynet_forward_v1`。在宿主机的 forward 链内，先执行已有的限制和拒绝规则，再在指定放行位置加入 `jump mynet_forward_v1`。不修改默认策略。不要把其他业务的规则放进这条专用链。

在 MyNet 数据目录的 scripts 下创建 `firewall.mynet.forward.nft`，文件首行须为以下完整标记并以换行结尾。该目录及文件只允许管理员写入。

```
# mynet-managed-forward-v1
```

确认宿主机已经创建专用链且防火墙启动和重载后会执行 MyNet 的规则重放，再运行 `mynet firewall sync`。同步使用与 NAT 相同的隧道和上联接口，只刷新专用链。IPv4 出向要求源地址回程经该隧道，回向只接受已建立及关联连接。未启用网关或缺少设备时，专用链清空。未创建标记文件的主机保持原有管理方式。

## 验证与撤销

用 `nft list chain inet filter mynet_forward_v1` 确认实际设备名。通过客户端发起新的 HTTPS 请求，核对证书、响应及两个方向的计数变化。只验证隧道节点 ping 无法证明公网转发生效。

撤销时先备份并移出托管文件，再由管理员在同一事务中移除宿主机跳转、专用链和对应的持久配置。不要清空共享 forward 链。
