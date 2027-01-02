# origin.mynet.club 统一回源改造方案

设计基线为 mynet_agent 382f653、mynet_api 8adafc7、mynet_proxy de90cac 工作区源码。以下保留设计依据和迁移要求，当前实现差异见下节。范围限于 MyNet 自有代码、配置及自有数据表。保持 SaaS vendor、框架表结构、框架域名生命周期和普通 Web 路由不变。

## 当前实现与兼容边界

- 新实例在本地 WebUI 通过配对码及明确授权启用。未指定域名的手动证书或专用 Nginx 模式使用统一回源，旧实例不自动切换。协议见 mynet_proxy/PROTOCOL.md。
- 统一回源和 gw-* 复用同一 Nginx TLS 配置，按精确 Host 要求客户端验证成功，并由 API 再验实际 SNI 和证书。控制面心跳和续期不要求外域提示。用户侧绑定和 OAuth 流程保持原样。内部使用 16 位 ID 或有效 slug，冲突、停用或不可解析时拒绝，无自定义域名兜底。
- WSS 采用数据库事务变更记录加网关批量查询。每个网关独立维护游标，无需新增消息服务。正常空闲连接无逐条远程调用；存在活跃授权组时仍有网关级查询。现有 Go 在收到后端验证结果前只登记连接和寻址，保留原节点协议的后续独立鉴权。升级顺序见 mynet_api/deploy/gateway-local-verification.md。
- MyNet 迁移仅操作 tenant_gateway_proxy_instances、nodes 上的两个触发器，以及新建的 gateway_socket_clock 和 gateway_socket_changes。自动 slug 与 tenant_domains 保持框架原状。

## 1. 自动域名核对

下列路径相对 mynet_api/vendor/dsplat。以 MyNet 当前安装版本为准。

| 路径 | 结论 |
|---|---|
| multi-tenant-saas-module-infrastructure/Services/AutoSlugGenerator.php:26–48 | 与 Neihang 同文件逐字节一致。默认 t- 加六位随机字符，不从 ID 推导。字符集含字母和数字，未强制两类都有 |
| 同模块 Services/TenantService.php:99–127、Services/TenantOnboardingService.php:370–385 | 创建和入驻写 tenants.slug、slug_status。单独提供 domain 才走自定义域名流程 |
| 同模块 Database/migrations/2027_01_01_000001_create_tenant_domains.php:45–78 | 回填来源是 tenants.domain，未展开 slug |
| multi-tenant-saas-module-domain/Services/ManagesTenantDomains.php:80 | 自定义域名申请写 pending，按原验证、激活、停用流程维护 |
| infrastructure 模块 Support/DomainHost.php:33–47、100 起 | TrustedGatewayHost 返回非空时必须通过 resolve。已有 tenant_domains 时要求有效的精确域名记录及活跃租户 |
| 同模块 Http/Middleware/IdentifyTenant.php:85–114、284–335 | 实际请求 Host 可走通配子域，16 位数字按 ID 查，否则按有效 slug 查。委派域不走此分支 |

结论是默认不会写入。不能把自动 slug 塞进 TrustedGatewayHost，也不要伪造自定义域名记录。生产存量是否存在人工记录需单独核对。开发库用框架服务分别创建无 domain 租户和有自定义域名租户，变更 slug、激活及停用自定义域名后各查一次。以下只读 SQL 以默认基域为例。

```sql
SELECT t.tenant_id, t.slug, t.slug_status, d.status, d.tenant_id AS mapped_tenant
FROM tenants t LEFT JOIN tenant_domains d
  ON d.normalized_domain = CONCAT(t.slug, '.mynet.club')
WHERE t.slug LIKE 't-%';
```

## 2. 入口和身份

| 入口 | 租户依据 | 处理 |
|---|---|---|
| 普通 Web、已绑定自定义域名、官方 Console | 原 Host、已有域名状态和框架授权 | 原样运行，受保护外域继续禁止直打 |
| 旧 gw-* 回源 | 旧 origin_host、证书、外域授权 | 保留旧通道及预检，按实例迁移 |
| origin.mynet.club:443 | 平台 mTLS 实例证书和服务端登记 | 只允许新模式授权实例，HTTPS、节点 WSS、预检和 Relay 共用 |
| 用户本地 Proxy | 入口证书覆盖的实际域名 | 用于浏览器同源与展示，不能选择租户 |

三种 Host 分开保存。transportHost 固定 origin.mynet.club，publicHost 来自本地已核对的访问域，frameworkHost 仅由后台从可信租户构造。禁止从客户端提供的租户头、URL、Origin 或 publicHost 推导证书租户。平台保留 origin 标签，启用前检查已有 slug、DNS 和域名冲突。禁止通过通配站点、默认站点、其他端口或直接 IP 绕过专用入口。

## 3. 实例配对与代理

1. MyNet 自有实例记录增加回源模式和授权状态，默认 legacy。新模式以 tenant_id、instance_id、证书登记及策略版本绑定，允许无外部域名。授权时记录该租户当前生效的网关域，以后新增的受管域不会自动授权。检查旧表非空和唯一约束，必要时增设独立实例授权表。不要给多个租户写相同的旧 origin_host，不创建假域名。租户暂停、停用、实例撤销和签发锁在两种模式均有效。调整 BusinessEntry、签发、续签、预检、就绪检查，避免将新模式误归为 unconfigured 或开放旧直连。
2. 新配对使用已认证管理员确认租户、一次性配对码、实例公钥和持钥证明，服务端签发含租户及实例身份的 clientAuth 证书。保留旧版精确 OAuth 回调。无登记域名的新流程优先使用设备授权轮询，不允许根据任意 Host 生成授权码回调。登录授权与回源凭证分离。
3. mynet_proxy 的 setup、manifest、续签、doctor、动态切换及 edge 校验显式支持配对保留值和固定回源名。旧版沿用 gw-* 白名单。校验服务端证书、SNI 和 Host。手动证书模式允许省略 -domain，按实际 SNI 选择证书并校验 SAN、有效期、密钥和 Host 一致性。Nginx 模式只信专用套接字及受控虚拟主机。ACME 仍需本地明确申请域名，禁止任意来访触发签发。
4. 清理身份头及其重复、下划线变体，由代理重建规范外域提示。入口禁止平台保留域。若外域已被其他租户占用或属于已禁用、撤销的受管绑定，拒绝，不通过自由外域模式绕过。现有受管域继续执行原实例授权、激活和预检策略。未登记外域只作展示，远端无法仅凭代理声明验证其所有权。
5. Portal 本地覆盖、缓存和品牌清单按租户、实例、外域、策略版本隔离，换绑清空。敏感响应不共享缓存。客户端后续 API、节点 WSS、Relay 地址保持用户入口，不下发内部域名。

## 4. 上级网关和框架适配

1. 在 deploy/nginx-gateway-origin.conf.template 和实际生效模板保留 origin 精确域名并设置专属证书校验。强制验证 Proxy CA，逐请求核对真实 SNI、Host 与受保护入口参数。限制路径，禁止公开内部验证路由。动态 API 经 EnforceGatewayOriginTrust，静态资源、WSS、预检和 Relay 经同一策略的 auth_request。代理侧不得传入可信 FastCGI 参数。
2. GatewayOriginTrustService 在旧 origin 查表及所有 passthrough 之前识别新站点。调用 GatewayProxyCertificateService::verifyPresentedCertificate，仅传受信通道的证书，核对签发链、用途、时间、SPIFFE、序列号、指纹、登记、归属和吊销。再按证书租户和实例读取有效授权、租户状态、策略版本与撤销版本。任何缺失、存储异常或无上下文均拒绝。旧 gw-* 不放宽。一次请求复用验证结果。
3. 优先在新模式使用框架已有的 16 位租户 ID 通配子域作为内部请求 Host，基域取 config('domain.wildcard_base')。它不随 slug 变化，不需 DNS 或公网证书。上线前检查 ID 格式、通配配置、平台保留与委派冲突。非 16 位存量租户使用当前 active slug，校验唯一、未委派且属于同租户。无可用通配入口时拒绝并报告。切勿自动放开停用的业务入口。
4. 在 MyNet 全局中间件完成真实传输校验之后、框架首次读取 Host 之前，对需要框架解析的请求使用隔离的请求副本或受控作用域设置内部 Host。清除转发 Host，保持请求容器、路由和 URL 生成器一致，结束时恢复。新模式通配路径下 VerifiedGatewayHost::resolve 明确返回 null，跳过旧 gw-* 桥接，让 DomainHost::request 读取内部 Host。自定义域路径才使用精确域名桥接。仅有该接口返回 null 而实际 Host 仍为 origin 会失败。普通 Web 请求不改写。
5. 在执行控制器和任何写操作前核对入口租户与证书租户一致，拒绝冲突的租户参数、会话、邀请、节点及资源归属。覆盖 GatewayDomainResolver、ResolveTenantFromGatewayDomain、BusinessEntry、品牌清单、未挂 IdentifyTenant 的注册及公开路由。已认证 Operator 的合法管理目标按现有授权单独判断，不改变入口租户，不改变官方 Console。回环复验不得用内部逻辑域代替真实传输域。
6. EnforceGatewayOriginTrust 的 Sanctum、CSRF、Origin/Referer 继续使用 publicHost。Cookie 使用 Secure、Host-only 和合适的 SameSite。页面与跳转优先相对路径，仅对明确允许的内部目标生成外部链接。不得按声明的外域生成重置密码、签名链接或 OAuth 回调，使用已验证业务域或固定官方入口。检查登录、退出、重定向、跨请求状态恢复与多域缓存。

## 5. WSS 和长连接成本

旧实现对每条启用受信入口的连接每 15 秒调用一次 PHP。新实现在 gateway/socket_changes.go、GatewayEntryVerifyController.php 和 SocketChanges.php。

- 仅建立连接时完整校验入口凭证、策略和节点归属。每个活跃网关每 10 秒按租户、证书、实际外域分组取变更。每批最多 64 组并限制请求长度，整轮 4 秒超时。只读取授权相关列和增量节点 ID，空闲时不扫描在线节点。1 万条连接共用两组时每轮一次请求。
- 节点归属、启停、删除的变更在事务内更新版本。每个节点只保留最后一次变更，复核时对比连接建立版本，避免旧变更关闭新连接。在线状态与心跳刷新不写变更。授权摘要变化时只断开相应组。证书过期由本地定时器处理。游标回退、超过 4096 个变更、响应异常等情况关闭相应批次，客户端重连重验。
- 原有 /v1/node/connect、/v1/gateway/preflight、/v1/relay 保持既有协议。回环服务仅允许受信通道。保留 WSS 升级、节点子协议、跨站检查、心跳和重连。不额外维持逐连接轮询。回退通过兼容旧 Go 的 API 实施。

## 6. 迁移、验证和回退

1. 开发环境先做最小验证，分别用无绑定自动 slug、已改 slug、已有 Web 域名租户跑真实中间件链。断言真实 origin 校验、框架 entry_tenant_id、业务 tenant_id、前端可见 Host，检查请求结束无状态泄漏。失败则暂缓切换，不改 vendor。
2. 先兼容读取两种协议，再启用服务端、网关和新代理。新实例显式选择新模式，旧实例维持原配置。迁移旧实例需另建状态目录并重新授权，保留原可回退绑定。平台域名固定白名单，禁止失败后自动降级。长连接优化随 Go 网关切换，先确认回环返回新协议头。
3. 本地客户端或本地 WebUI 验收，使用隔离测试域及测试 CA。两租户、每租户两个外域，覆盖未绑定、已绑定、外域冲突、停用、改 slug、通配证书、SNI 错配、旧 gw-*、直连保护、会话和品牌隔离。测试伪造头、跨租户参数、暂停与证书到期，确认均未进入错误租户。
4. 运行 mynet_proxy 的 edge 和配对测试、mynet_api 的 Gateway 功能测试及 mynet_agent 的 gateway 测试。经真实 Nginx 验证 101、双向通信、长时间空闲、重连、跨实例踢线、策略更新、证书轮换、撤销、节点迁移、事件丢失、重放及网关重启。验证 Relay 和普通 Web 不回归。分别记录管理在线、方向可达及实际业务结果。
5. 观察 403/421/502、登录失败、跨租户拒绝、101 成功率、断线原因、内部复验 QPS、数据库查询量、事件滞后和撤销至断线延迟。跨租户误放行立即关闭新入口。长连接优化可独立恢复原检查；回源异常按实例恢复旧授权和配置，仅对仍有效的旧绑定回退，无旧绑定则保持拒绝。保留审计和吊销记录，不恢复已撤销凭证。
