# Linux 与 OpenWrt 的 MCP 调试

保留设备上的 `127.0.0.1:8096`。这个监听还提供管理 API 和本地 WebUI。不要为调试修改 mynetd 的监听地址、OpenWrt 防火墙或 LuCI 转发规则。以下示例只在已授权的开发设备上使用，`mynet-lab` 是已配置并核对主机身份的 SSH 别名。

## 优先使用 stdio

设备已安装带 MCP 子命令的 mynet 时，在开发机配置一个独立的 MCP 客户端条目。指定每台设备自己的别名，避免将远端的“本机”误认成开发机。

```json
{
  "mcpServers": {
    "mynet-lab": {
      "command": "ssh",
      "args": ["-T", "-o", "BatchMode=yes", "mynet-lab", "mynet", "mcp", "serve", "--stdio", "--endpoint", "http://127.0.0.1:8096/mcp"]
    }
  }
}
```

远端非交互式环境没有 mynet 时，指定实际安装的绝对路径。不要给 CLI 分配终端。远端 shell 不应向标准输出打印欢迎文本。首轮只核对 initialize、tools/list 和只读查询结果。外部写动作只预览，模型参数不能代替原生确认。调试完成后关闭对应客户端会话。

## 调试 HTTP 或目标仅有守护进程

当管理员允许 SSH 本地转发时，在开发机运行以下命令。

```sh
ssh -N -T -o ExitOnForwardFailure=yes -L 127.0.0.1:18096:127.0.0.1:8096 mynet-lab
```

另开终端，只读检查 MCP 元数据和可用工具。通过转发访问的服务属于目标设备。不要给 LAN 其他机器共享此端口。转发会让开发机本地进程也能访问目标的其他管理路径，仅用于可信开发机上的短时诊断。

```sh
curl --noproxy '*' --fail --silent --show-error http://127.0.0.1:18096/mcp
curl --noproxy '*' --fail --silent --show-error \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  http://127.0.0.1:18096/mcp
```

查看 Agent 版本、动作注册表版本和实际工具列表。先确认连接的是目标设备，再做具名只读诊断。调试结束在 SSH 窗口按 Ctrl+C，确认 18096 已关闭。转发被禁用时回到 stdio，不要为此放宽路由器策略。

## 何时再考虑单独监听

只有在受管实验室需要多个客户端长期自动联调、无法使用现有 SSH 通道时，再评估独立的调试服务。它应默认关闭，独立路由只提供经过筛选的 MCP 只读工具，使用独立的客户端身份认证、指定接口与源地址限制、短时授权、自动到期、审计和资源预算。接口消失时停止监听。不要沿用管理路由、浏览器会话或本机可信确认权限。对未授权来源、错误接口和过期会话分别验证拒绝结果。
