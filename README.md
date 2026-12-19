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

在 `query_matcher` 的 `args.domain` 或 `response_matcher` 的 `args.cname` 中加入 `"geosite:cn"`，并在原有流程中调用该匹配器。`geosite:分类@属性1@属性2` 要求同时具备两个属性；`geosite:!分类` 反转该项匹配。分类或带属性的结果为空时拒绝加载，更新失败则保留旧规则和旧文件。现有 `provider:` 引用不变。

`data_providers` 中通过 `provider:标签` 引用的文本规则文件也支持单独写 `geosite:分类`、`geosite:分类@属性` 或 `geosite:!分类` 行，并可与现有规则混用。文本规则中 `full:` 为完整域名匹配，`domain:` 或省略前缀为域名及其子域名匹配，`keyword:` 为关键字匹配，`regexp:` 为正则匹配；`provider:标签:属性` 这种 V2 数据文件写法保持原有行为。

要用 Web GUI 查看状态或触发更新，把 `api.http` 设为回环地址（例如 `127.0.0.1:9091`），并为内核与 GUI 设置同一个 `MOSDNS_GEOSITE_TOKEN` 环境变量。仅启用内核定时更新不需要令牌或 HTTP API。

### GeoIP 地址分类自动更新

显式设置 `geoip-path` 或 `geox-url.geoip` 后启用 GeoIP 数据管理，默认路径为工作目录的 `geoip.dat`。自动更新与 GeoSite 共用 `geo-auto-update` 和 `geo-update-interval`（默认 24 小时）；启动时文件缺失且配置了下载源或自动更新会先下载再启动。`provider:geoip:cn` 等 V2 数据引用保持不变，`data_providers` 的 `auto_reload` 会重新加载替换后的文件。下载失败、校验失败或中断时保留旧数据和旧文件。

```yaml
geoip-path: geoip.dat
geox-url:
  geoip: https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat
```

`GET /geoip/status` 查看状态，`POST /geoip/update` 触发更新，需要 `api.http` 和 Bearer 令牌（`api.geoip_update_token` 或 `MOSDNS_GEOIP_TOKEN`，未设置时回退到 GeoSite 的令牌配置）。

#### 电报社区：

**[Mosdns-x Group](https://t.me/mosdns)**

#### 关联项目：

**[easymosdns](https://github.com/pmkol/easymosdns)**

适用于 Linux 的辅助脚本。借助 Mosdns-x，仅需几分钟即可搭建一台支持 ECS 的无污染 DNS 服务器。内置中国大陆地区的优化规则，满足DNS日常使用场景，开箱即用。

**[mosdns-v4](https://github.com/IrineSistiana/mosdns/tree/v4)**

一个插件化的 DNS 转发器。是 Mosdns-x 的上游项目。
