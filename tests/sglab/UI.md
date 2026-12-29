# 智能网关页面联调

仅供一次性隔离测试机使用。使用带网络命名空间、veth、TUN、nftables 和 ip-full 的 Linux 或 OpenWrt。OpenWrt 在 192.168.100.20 对应 SDK 编译 GNB，Go 工具也在该机生成。不要上传设备凭据或整个工作区。

在 Agent 仓库用目标架构生成两个工具。D 是仅 root 可访问的绝对路径，目录内还需要同架构的 gnb、gnb_ctl、gnb_crypto。

```sh
go test -c -tags sglab -o "$D/sgdns" ./mynet
go build -tags sglab -o "$D/sglab" ./tests/sglab
```

目标机上分别启动以下进程，等待第一条输出 UI_READY 再接入页面。

```sh
SG_ETH_LAB=1 SG_UI_LAB=1 "$D/sglab" "$D"
"$D/sglab" __web
```

HTTP 只监听回环 18769，仅挂载智能网关处理器。测试时将本地页面的 API 代理到这里。LuCI 在隔离虚拟机内通过原生 rpcd 桥连接本机 8096，运行第二条命令时追加 `--luci` 直接监听空闲的 8096 回环端口。不要将测试服务暴露给局域网或覆盖已运行的服务。

1. 刷新并核对两个已核验地址 192.168.99.11、192.168.99.12。
2. 开启分流，新增两条“全部外网走网关”方案，出口分别为 2、3。
3. 新增设备组，设为出口 2。把两台设备加入该组，为 .12 单机指定出口 3。
4. 预览应显示影响两台设备，.11 来源为组，.12 来源为单机。
5. 开始试用。受控客户端各向 8.8.8.8 和网关发起 DNS 查询，核对同一目标的出口标记，再验证 UDP 和 HTTPS 回包。两台都成功后试用操作才返回。
6. 在 60 秒内立即恢复。两台客户端重新尝试连接，未标记流量不能到达实验服务。刷新检查试用消失、分流关闭、设备组恢复。
7. 停止 HTTP，再执行 `echo '{}' | "$D/sglab" __rpc stop`。检查退出时的 UI_OP、UI_TRAFFIC_PASS、ROUNDTRIP 和 REVERT 记录，撤销临时转发，清理测试目录。

此模式使用永久邻居和临时授权的实验出口、测试 CA 与专用 DNS 监听器。测试执行器复用设备发现、预览、事务和来源编译，调用真实 nftables 和 GNB。未覆盖完整 mynetd 登录、正式配置目录、自动下发、运行中守护进程恢复或公网出口。撤销验收针对试用期间的立即恢复。

## 浏览器复测

`browser/webui.py` 和 `browser/luci.py` 使用 Python Playwright 与 Chromium。只对新建、隔离的测试环境运行，两个脚本应串行。WebUI 使用中文页面，LuCI 使用英文界面。LuCI 脚本只适用于允许初次空口令登录的实验镜像，请勿用于现网。

- WebUI 将 `MYNET_SMART_GATEWAY_UI` 指向挂载 GUI 仓 `src/pages/local/LocalSmartGatewayPage.vue` 的本地页面，使用 Vue 和 Quasar，并把同源的 `/api/v1` 代理到本次服务。脚本通过页面选项填写配置，另外读取状态和预览结果做断言。
- LuCI 通过 `tools/stage_luci.py` 生成菜单与对应版本的 JS，安装 rpcd、ACL 及 Makefile 声明的依赖，包括 curl。按清单逐个安装，不向根目录解包带目录元数据的归档。确认 `ubus call mynet smart-gateway-state '{}'` 成功。将 `MYNET_LUCI_URL` 设为本地隧道下的完整路径 `/cgi-bin/luci/admin/services/mynet/smart-gateway`。
- 两次运行分别设置不同的 `MYNET_SMART_GATEWAY_ROUND` 作为临时组名后缀。观察每轮的客户端与出口进程记录。只验证试用和撤销，不点击保留。
