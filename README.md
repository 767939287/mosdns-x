## Mosdns-x

Mosdns-x 是一个用 Go 编写的高性能 DNS 转发器，支持运行插件流水线，用户可以按需定制 DNS 处理逻辑。

**支持监听与请求以下类型的 DNS：**

* UDP
* TCP
* DNS over TLS - DoT
* DNS over QUIC - DoQ
* DNS over HTTP/2 - DoH
* DNS over HTTP/3 - DoH3

功能概述、配置方式、教程，详见：[wiki](https://github.com/pmkol/mosdns-x/wiki)

下载预编译文件、更新日志，详见：[release](https://github.com/pmkol/mosdns-x/releases)

### GeoSite 域名分类

将以下配置合并到主配置的顶层。默认使用当前工作目录的 `geosite.dat`，不自动更新；开启自动更新后默认每 24 小时拉取 MetaCubeX 数据。显式给出 `geox-url.geosite` 或开启自动更新后，首次引用规则且文件缺失时会自动下载。自定义下载源应使用 HTTPS，且由管理员信任。

```yaml
geosite-path: geosite.dat
geo-auto-update: true
geo-update-interval: 24
```

在 `query_matcher` 的 `args.domain` 或 `response_matcher` 的 `args.cname` 中加入 `"geosite:cn"`，并在原有流程中调用该匹配器。也可在 `query_matcher` 中使用独立的 `geosite` 列表（如 `geosite: [cn, ads]`，值与逗号分隔均可）匹配查询域名；`rule_set` 与 `geosite` 任一命中即可，它们整体再与 `qtype`、`client_ip` 等其他条件按 AND 匹配。响应侧 IP 匹配使用 `geoip`，不要配置顶层 `geosite`；CNAME 域名仍通过 `cname` 中的 `geosite:` 写法匹配。`geosite:分类@属性1@属性2` 要求同时具备两个属性；`geosite:!分类` 反转该项匹配。分类或带属性的结果为空时拒绝加载，更新失败则保留旧规则和旧文件。现有 `provider:` 引用不变。

`data_providers` 中通过 `provider:标签` 引用的文本规则文件也支持单独写 `geosite:分类`、`geosite:分类@属性` 或 `geosite:!分类` 行，并可与现有规则混用。文本规则中 `full:` 为完整域名匹配，`domain:` 或省略前缀为域名及其子域名匹配，`keyword:` 为关键字匹配，`regexp:` 为正则匹配；`provider:标签:属性` 这种 V2 数据文件写法保持原有行为。

要用 Web GUI 查看状态或触发更新，把 `api.http` 设为回环地址（例如 `127.0.0.1:9091`），并为内核与 GUI 设置同一个 `MOSDNS_GEOSITE_TOKEN` 环境变量。仅启用内核定时更新不需要令牌或 HTTP API。

### GeoIP 地址分类自动更新

显式设置 `geoip-path` 或 `geox-url.geoip` 后启用 GeoIP 数据管理，默认路径为工作目录的 `geoip.dat`。自动更新与 GeoSite 共用 `geo-auto-update` 和 `geo-update-interval`（默认 24 小时）；启动时文件缺失且配置了下载源或自动更新会先下载再启动。`response_matcher` 可直接使用 `args.geoip: [cn, private]`（值与逗号均可）匹配应答中的 A/AAAA 地址，自动更新后已加载的 `geoip` 匹配器会同步切换；未启用 GeoIP 数据时启动报错。`query_matcher` 不支持 `geoip`，查询侧 IP 条件请使用 `client_ip`。`provider:geoip:cn` 等 V2 数据引用保持不变，`data_providers` 的 `auto_reload` 会重新加载替换后的文件。下载失败、校验失败或中断时保留旧数据和旧文件。

```yaml
geoip-path: geoip.dat
geox-url:
  geoip: https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat
```

`GET /geoip/status` 查看状态，`POST /geoip/update` 触发更新，需要 `api.http` 和 Bearer 令牌（`api.geoip_update_token` 或 `MOSDNS_GEOIP_TOKEN`，未设置时回退到 GeoSite 的令牌配置）。

### DNS 规则集合（mihomo rule-providers）

支持顶层 `rule-providers`，原有 `data_providers` 和 `provider:` 引用保持不变。规则集合在 `query_matcher` 或 `response_matcher` 中通过 `args.rule_set: [集合名]` 引用，不使用 mihomo 的代理策略和顶层 `rules`。同一 `rule_set` 列表内任意集合命中即可；查询侧 `rule_set`/`geosite`、响应侧 `rule_set`/`geoip` 之间任一命中即可，它们与匹配器的其他条件之间仍为 AND。

也可在 `query_matcher` 的 `args.domain` 中写 `domain: ['provider:geosite:geolocation-cn', 'rule-set:ChinaDomain']`。两条域名规则任一命中即可，再与 `qtype`、`client_ip` 等其他字段按 AND 匹配。`domain` 内的 `rule-set:` 只检查查询域名，不检查 IP 或客户端地址；独立的 `args.rule_set` 行为不变。

```yaml
rule-providers:
  google:
    type: inline
    behavior: classical
    format: yaml
    payload:
      - DOMAIN-SUFFIX,google.com
      - DOMAIN-SUFFIX,googleapis.com

plugins:
  - tag: google_query
    type: query_matcher
    args:
      rule_set: [google]
```

`query_matcher` 使用查询域名及客户端 IP，不额外解析 IP；`response_matcher` 使用 Answer 中的 CNAME 目标、A/AAAA 地址及客户端 IP，没有响应时不匹配。组合多个规则来源时，查询侧 `rule_set`/`geosite`、响应侧 `rule_set`/`geoip` 中任意一项命中即可，再与 `qtype`、`client_ip` 等其余条件按 AND 匹配：

```yaml
plugins:
  - tag: split_query
    type: query_matcher
    args:
      rule_set: [ChinaDomain]
      geosite: [geolocation-cn, google-cn, private]
      qtype: [1, 28]
  - tag: split_response
    type: response_matcher
    args:
      rule_set: [ChinaIp, ChinaIpV6, ChinaCompanyIp]
      geoip: [cn]
```

完整 DNS 流程示例见 `scripts/rule-providers-example.yaml`。

规则来源支持 `type: http`（`url`、`path`、`interval`、`header`）、`type: file`（`path`）和 `type: inline`（`payload`）。`interval` 单位为秒，0 表示不定时更新；file 来源设置正数也会轮询重载。HTTP 来源启动时尝试下载，失败时使用有效缓存；后续下载或解析失败保留旧规则和旧缓存，成功后原子替换，无需重启。省略 HTTP `path` 时使用 `rules/<URL 的 SHA-256>`，路径限制在 `-d` 工作目录内，启动时拒绝符号链接路径；不同集合不能共用缓存文件。集合名称不区分大小写。

- `behavior: domain`：支持精确域名、`+.example.com`（含本域及任意层子域）、`*.example.com`（一层子域）和 `.example.com`（仅子域）。
- `behavior: ipcidr`：支持 IPv4/IPv6 CIDR。
- `behavior: classical`：仅支持 DNS 能判断的 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`MATCH`。IP 规则可带 `no-resolve`，不会为此发起额外 DNS 查询；其他规则、代理策略参数会报错。正则使用 Go RE2，不支持回溯引用或前后向断言。
- `format: yaml`（默认）读取 `payload: [规则...]`；`format: text` 每行一条规则；`format: mrs` 读取 mihomo MRS v1，仅支持 domain/ipcidr，并保留紧凑域名树/IP 区间，不展开全部字符串。
- `path-in-bundle` 支持从 ZIP/tar.gz 中读取指定普通文件，不将归档解压到磁盘。ZIP 限制为不含注释的普通单卷归档，不支持 ZIP64；目录元数据不超过 4 MiB，归档最多 10,000 个成员。
- `size-limit` 单位为字节。与 mihomo 的 0 无限制不同，本实现 0 使用 64 MiB 安全上限；原始下载及解压后数据均受限。解析器另有 128 MiB 总上限，YAML 最多 8 MiB，大型集合建议使用 text/MRS；最多 200 万条规则，单条最长 4 KiB。
- `proxy` 省略或 `DIRECT` 时直连；也可指定 HTTP(S)/SOCKS5 代理 URL，仅用于规则下载，不支持 mihomo 代理组名称。

HTTP 集合示例（URL 由管理员替换为实际可信规则源）：

```yaml
rule-providers:
  remote_domains:
    type: http
    url: https://example.invalid/domains.yaml
    path: rules/domains.yaml
    interval: 86400
    behavior: domain
    format: yaml
    size-limit: 67108864
    header:
      User-Agent: [mosdns-x]
```

#### 电报社区：

**[Mosdns-x Group](https://t.me/mosdns)**

#### 关联项目：

**[easymosdns](https://github.com/pmkol/easymosdns)**

适用于 Linux 的辅助脚本。借助 Mosdns-x，仅需几分钟即可搭建一台支持 ECS 的无污染 DNS 服务器。内置中国大陆地区的优化规则，满足DNS日常使用场景，开箱即用。

**[mosdns-v4](https://github.com/IrineSistiana/mosdns/tree/v4)**

一个插件化的 DNS 转发器。是 Mosdns-x 的上游项目。
