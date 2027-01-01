<img src="assets/brand/readme-header.png?v=2" alt="blink-gate — allow · challenge · refuse, once per request">

站在站点前面，按一份策略给每个请求下一个结论：放进来、先去验证、直接拒掉——结论在请求到达站点之前就已经定了。

[English](README.md)

## 为什么做这个

个人站点上放着正经写的东西，会招来两种机器流量：搜索引擎把读者带过来，训练爬虫把内容搬走。整站立一堵墙，两种都挡住了。这个项目是为了让前一种照常进来，后一种进不来。

它原本是我自己站点的门卫，2026-12-29 起在 `shadow` 模式跑着。线上那份配置不属于这个仓库，这里只有通用部分。

## 一个请求怎么被判定

nginx 通过 `auth_request` 把每个页面请求发给 `GET /check`，带上访客地址、UA 和路径。blink-gate 从上往下扫策略，命中第一条规则就返回结论。

<img src="assets/drawings/how-a-request-is-judged.zh.png" width="960" alt="手绘卡片：一个请求经过访客、nginx、/check，从 200 放行、401 去验证、403 拒绝三种出口离开">

单个静态二进制（strip 后约 13 MB），没有运行时依赖，也没有数据库。在 Apple Silicon MacBook Air（darwin/arm64，Go 1.22.12）上用一份 8 条规则的混合策略实测：单协程一次判定约 2.7 微秒（多协程并行摊销约 0.51 微秒/次，`0 allocs/op`），`/check` 完整 HTTP 处理函数在进程内平均约 1.5 微秒/次；空闲 RSS 实测约 10 MB。跑 `make bench` 可以在你自己的机器上复现；nginx 回环转发本身的往返耗时要另算在这之上。

`shadow` 模式下三种结论都返回 200，什么都不拦，真实判定放在响应头和日志里。新部署都从这个模式开始。

## 访客看到什么

挑战页就一张卡片：一只小吉祥物、一根进度条、一句话、一行页脚署名。页面由服务自己渲染，素材来自二进制里的字节，或者你自己的品牌包——不引 CDN 字体，不挂统计，不加载第三方脚本。

卡片只有三个状态，每个状态换一次吉祥物和主色：

<img src="assets/drawings/three-states.zh.png" width="960" alt="手绘卡片：挑战页的验证中、通过、失败三个状态，以及从失败回到验证中的重试回路">

<img src="assets/screenshots/challenge-flow.gif" width="430" alt="一次完整的验证，从开始算到通过">

两种兜底用的是同一张卡片：

| 没有 JavaScript | 手机 |
| --- | --- |
| <img src="assets/screenshots/challenge-nojs.png" width="230" alt="关掉 JavaScript 后的答题兜底"> | <img src="assets/screenshots/challenge-mobile.png" width="150" alt="手机上的挑战卡片"> |
| 关掉 JS 就跳过谜题，改用一道算术题，答对了照旧发同一种通行 cookie。 | 一样的内容压成一列。手机上默认难度低一些（`-challenge-bits-mobile`）。 |

上面的截图取自 [`examples/brand/wink-sakura`](examples/brand/wink-sakura) 这个示例包：水豚吉祥物的三个姿态、樱花配色、一行页脚署名。`blink brand preview <目录>` 能在本机把同一张卡片起出来，带状态按钮，包还没上前线就能先看。

## 安装

不想编译可以直接下编译好的静态二进制：每个 [GitHub Release](https://github.com/tianjinhan/blink-gate/releases) 都挂了 Linux 的 amd64 和 arm64 产物与 `SHA256SUMS`（`v0.6.0` 及之后的 tag 会附带 `darwin/arm64` 二进制和逐二进制的 SPDX SBOM）：

```bash
TAG=v0.7.0
ARCH=amd64   # arm64 机器改成 arm64
curl -LO "https://github.com/tianjinhan/blink-gate/releases/download/${TAG}/blink-gate-${TAG}-linux-${ARCH}"
curl -LO "https://github.com/tianjinhan/blink-gate/releases/download/${TAG}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 0755 "blink-gate-${TAG}-linux-${ARCH}" /usr/local/bin/blink
```

`v0.3.0` 之后的版本在推送 `v*.*.*` 标签时会由 GitHub Actions 自动构建发布，工作流不会往仓库里写任何 git commit。更新记录见 [`CHANGELOG.md`](CHANGELOG.md)。

官方多架构容器镜像（`linux/amd64` 和 `linux/arm64`）发布在 `ghcr.io/tianjinhan/blink-gate`：`:edge` 跟随 `main` 分支构建；在镜像工作流上线之后推送的 tag 还会生成 `:<tag>`（例如 `:v0.7.0`）、`:<不带 v 的版本号>`，正式版 tag 同时更新 `:latest`：

```bash
docker run --rm ghcr.io/tianjinhan/blink-gate:edge version
```

镜像自带 SLSA 来源证明、SBOM 证明材料 和 cosign 免密钥签名。本地验证签名（cosign v3）：

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/tianjinhan/blink-gate/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/tianjinhan/blink-gate:edge
```

从源码构建需要 Go 1.22 或更新：

```bash
git clone https://github.com/tianjinhan/blink-gate
cd blink-gate
make build            # 产出 ./blink
sudo install -m 0755 blink /usr/local/bin/blink
```

[`deploy/`](deploy/) 里有加固过的 systemd 单元和日志轮转规则。单元用专用用户跑，`ProtectSystem=strict`、空能力集、内存上限 96MB：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin blink
sudo install -d -m 0750 -o root -g blink /etc/blink
sudo install -d -m 0750 -o blink -g blink /var/log/blink
```

`blink serve` 有四个值得记住的参数：`-policy`、`-listen`（默认只听回环）、`-log`、`-trusted-proxies`（默认信任回环；写 `none` 表示一个转发头都不信）。第五个 `-any-path` 只给那种会把原路径拼在判定地址后面的代理用——Envoy 就是，见下面「接进 nginx」一节。

## 写一份策略

```yaml
version: 1
default: allow          # 没写规则的页面正常打开
mode: shadow            # 只判定、只记录，不拦

rules:
  - name: owner         # 这条必须放最前，否则下面的规则会先吃掉你自己的访问
    match: { ip: ["203.0.113.10"] }
    action: allow

  - name: infrastructure    # robots.txt 必须让人读得到，否则搜索引擎连规则都拿不到
    match: { path: ["^/robots\\.txt$", "^/sitemap", "^/.well-known/", "^/(feed|rss|atom)"] }
    action: allow

  - name: ai-training-crawlers
    match: { ua: ["GPTBot", "CCBot", "ClaudeBot", "Bytespider"] }
    action: deny
    note: 训练型爬虫

  - name: heavy-content
    match: { path: ["^/novel/", "^/essays/"] }
    action: challenge
```

除了整份策略文件（[`examples/packs/`](examples/packs/) 里那三份每次挑一份用 `-policy` 指定），还可以保留一份公共基础策略、再往上叠加规则片段：用 `-packs-dir` 指向一个放 `rules:` 片段的目录。

```bash
blink serve -policy /etc/blink/policy.yaml -packs-dir /etc/blink/packs \
  -listen 127.0.0.1:9100 -log /var/log/blink/decisions.jsonl

# 不启动服务、不发 DNS 查询，只校验合并后的策略：
blink check -validate -policy policy.yaml -packs-dir examples/rule-packs
```

还可以用声明式 YAML 给策略写测试并检查规则覆盖率：

```bash
# 跑 tests/ 下所有 *.test.yaml（也可以直接传测试文件路径）：
blink test tests/

# 输出机器可读 JSON，或要求任何规则零覆盖就返回非零退出码：
blink test -json -fail-on-uncovered tests/
```

测试文件里写 `policy:`（相对测试文件所在目录解析），可选 `packs_dir:` / `verifiers:` / `geoip_asn:` / `geoip_country:`，以及 `cases:` 列表：每条用例的 `request:` 支持 `ip`、`ua`、`path`（可带 `?query`）、`method`、`host`、`headers`、`query`、`pass: pow|quiz|metarefresh`、`country`、`asn`、`honeypot`、`css_load`，`expect:` 写必填的 `action`（`allow` / `challenge` / `deny`）和可选的精确规则名 `rule`。`blink test` 全程不查 DNS、不执行 WASM 插件；未覆盖规则默认只报告，加 `-fail-on-uncovered` 才会判失败。仓库在 `tests/` 下自带全部 6 个内置规则和 `examples/policy.min.yaml` 的测试集，CI 跑 `go test ./...` 时会自动执行。

离线部署体检也可以接 `-doctor-profile`（预设 `deploy:` 参数和带 `reason` + 过期日 `until` 的 `WARN` 豁免列表，显式 CLI flag 优先；`FAIL` 项永远不能被豁免，过期豁免自动失效并告警，被豁免的项以 INFO 形式留在报告里）、`-doctor-fail-on-warn`（有 WARN 就返回非零退出码）、`-doctor-sarif <文件>`（额外导出 SARIF 2.1.0）以及 `-listen <地址>`（检查 `-doctor` 时服务监听非回环地址导致 `/metrics` 暴露的 `metrics.exposed-listen` 告警）：

```yaml
deploy:
  challenge: true
  proxy_upstream: "http://127.0.0.1:8080"
  challenge_key_file: "./challenge.key"
  listen: "127.0.0.1:9100"
ignore:
  - code: policy.partial-rollout
    reason: "首周灰度观察中"
    until: "2027-01-07"
```

`-packs-dir` 的合并规则（可直接抄的片段在 [`examples/rule-packs/`](examples/rule-packs/)，配套基础策略是 [`examples/packs-base.yaml`](examples/packs-base.yaml)）：

- 基础策略的规则排在**最前**，随后按文件名的字典序排各个片段文件（`10-...` 在 `20-...` 前）。本地例外放在基础策略里，优先级一定高于后叠上去的片段。
- 片段文件里只取 `rules:`；`default`、`mode`、`enforce_ratio` 永远以基础策略文件为准。
- 同名规则只在定义完全一致时去重；名字相同但内容不同的规则会直接拒绝加载，并在错误里同时指出两个来源文件，绝不悄悄二选一。
- `SIGHUP`（`systemctl reload blink`）会一起重读基础文件、片段目录和 `-verifiers` 范围表，不会因为某个片段里写了别的 `mode` 就误改运行模式。

默认规则从上往下匹配，命中即停（配了 `thresholds:` 打分模式见下文），顺序就是优先级。一条规则里的不同字段是「且」，同一字段里的多个值是「或」。除了 `ua`、`ip`、`path`、`host`（按请求域名匹配，忽略端口和末尾根点，大小写不敏感）和 `verified`，`match` 还支持：

- `match.method`：HTTP 方法，如 `["POST", "PUT"]`（大小写不敏感）。注意 nginx 的 `auth_request` 子请求方法固定是 `GET`，仓库里的 nginx 示例已经在 `location /` 用 `set $blink_method $request_method` 捕获真实方法并经 `X-Original-Method` 传给 blink；OpenResty 连接器也会直接传真实方法。
- `match.headers` 和 `match.query`：对请求头值和 URL query 参数值做正则匹配（如 `headers: { X-Client: ["^partner$"] }`、`query: { preview: ["^1$"] }`）。**请求头的值和 query 串绝不写进决策日志**。如果请求里根本没有这个 header 或 query 键，该条件一律不匹配（哪怕正则写的是 `^$` 也不会匹配缺失键）。
- `match.css_load`：访客是否持有有效的 CSS 探针 cookie（需开 `-css-probe`）。它和通过验证的 pass cookie 是两套完全独立的签名 token，`blink_css` 本身绝不能用来通过验证。

凡是条件数据缺失（比如没挂 ASN 库、回放旧日志缺 `http_method`、header 或 query 键不存在），一律按「不匹配这条规则」处理。完整起点见 [`examples/policy.min.yaml`](examples/policy.min.yaml)，字段逐个解释见 [`docs/policy-schema.md`](docs/policy-schema.md)。

**内置规则包（`import:`）与本地片段引用。** 不想把通用规则复制到每份策略里，可以用 `import` 原地引入；先用 `blink builtins` 看清内置包里到底写了什么：

```bash
blink builtins                         # 列出内置包名和用途
blink builtins ai-training-deny        # 打印这个包完整的 YAML 内容
```

```yaml
rules:
  - import: builtin:keep-internet-working
  - import: builtin:sensitive-files-deny
  - import: rules/my-local-overrides.yaml   # 相对基础策略文件所在目录解析
```

`builtin:` 在 `-packs-dir` 片段里和内存解析策略时也能用。本地相对路径 `import` **只允许出现在从磁盘加载的基础策略文件里**：绝对路径、逃出策略目录的 `..`、指向目录外的符号链接、非 `.yaml`/`.yml` 后缀、片段里夹带 `mode`/`default` 等顶层字段、循环引用和超深嵌套（上限 16 层）都会被直接拒绝。用到 `import` 的策略哈希按展开后的完整 YAML 计算，因此改被引用的片段也会改变日志里的 `policy` 哈希。

**打分模式（`thresholds` + `weight`）和限流（`limits`）。** 加上 `thresholds` 后可以把弱信号累加成分数，同时保留显式 `action` 规则的「硬判决」优先权：

```yaml
thresholds: { challenge: 20, deny: 50 }
rules:
  - { name: owner, match: { ip: ["203.0.113.10"] }, action: allow }  # 硬 allow 依然直接放行
  - { name: cloud-asn, match: { asn: [16509] }, weight: 25 }
  - { name: script-ua, match: { ua: ["curl", "python"] }, weight: 15 }

limits:                              # 有界漏桶限速
  rate_per_min: 60
  burst: 20
  action: challenge                  # 或 deny；命中限流时规则名固定为 "rate-limit"
```

只要命中任何一条带 `action` 的规则就立即按该规则判决（仍按顺序首命中）；没命中硬规则才把命中的 `weight` 相加，按阈值给出 `score-deny` / `score-challenge` / `score-default`（通过 `X-Blink-Score` 响应头和日志 `score` 字段输出）。`limits` 采用 32 分片加条目数硬上限的内存漏桶（`max_entries` 默认 65536，`key` 可选 `ip` 或 `ip_prefix`），支持 `exempt_paths` 豁免路径，并且**已经持有有效 pass cookie 的访客永不被 `limits` 限流**，杜绝「被限流 → 去验证 → 已验证又被限流」的死循环。

字段名写错会直接启动失败，不是警告：`defualt` 拼错时宁可服务起不来，也不要这条规则悄悄没生效。

## 核验身份

UA 是「声称」，任何人都能填任何值。`verified` 拿去核对的是服务方自己公布的身份信息——有官方网段文件的对网段，没有的用「正向确认反向 DNS」核对主机名与地址——于是白名单不再只是建议：

```yaml
  - name: googlebot-real
    match: { ua: ["Googlebot"], verified: ["googlebot"] }
    action: allow

  - name: googlebot-fake        # 同样的声称，但网络对不上
    match: { ua: ["Googlebot"] }
    action: deny
```

先命中先用，所以「核验后放行」必须在「一律拒绝」上面：真 Googlebot 照常拿页面，套着这个名字的爬虫拿到 403，普通浏览器两条规则都不碰。

```
$ blink verifiers
snapshot      2026-12-29
snapshot age  1 day
providers     9

provider        ranges
applebot        24
bingbot         29
chatgpt-user    364
duckduckbot     486
google-special  272
google-user     1096
googlebot       317
gptbot          18
oai-searchbot   39

Reverse DNS (forward-confirmed, cached with a TTL in serve):
provider     suffixes                              source
baiduspider  .baidu.com, .baidu.jp                 https://ziyuan.baidu.com/college/articleinfo?id=1002
yandexbot    .yandex.ru, .yandex.net, .yandex.com  https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots

Use these names in a rule: match: { verified: ["googlebot"] } or verified: ["baiduspider"].
Refresh a range table file with `blink verifiers -update -o verifiers.json`, or rebuild the bundled snapshot with `make verifiers`.
```

这张表是编译进二进制的快照——判定不等 DNS、不等 HTTP，机器不出网也能跑。`make verifiers` 会按服务方自己的地址重新拉一遍；每周一次的 workflow 会跑同一套抓取，有变化就报出来，但不替你提交（快照跟着发布走，让一个 bot 把提交推上去，仓库的贡献者列表里就永远留着它）。某个服务方拉不到时那次刷新直接失败，而不是让它悄悄从表里消失。`-verifiers <file>` 可以换成你自己维护的表。

#### 用 `match.asn` 匹配自治域

规则可以按客户端的 ASN 号匹配（`match: { asn: [16509] }`，也可以和 `ua`、`path`、`host` 或 `ip` 写在同一条规则里——同一规则内所有条件都要满足才算命中），数据来自 MaxMind 的 ASN `.mmdb` 数据库（如 `GeoLite2-ASN.mmdb`）。仓库不打包也不自动下载 ASN 数据库，把你自己的 `.mmdb` 路径用 `-geoip-asn` 传进来即可：

```bash
blink serve -policy policy.yaml -geoip-asn /usr/share/GeoIP/GeoLite2-ASN.mmdb
# 不准备 .mmdb 文件也能先试试规则（模拟来自 ASN 16509 的客户端）：
blink check -policy policy.yaml -asn 16509 -ip 203.0.113.1
```

`asn` 条件**绝不会悄悄失效或被忽略**。没挂数据库、客户端 IP 未知、或者库里查不到这个 IP（查询结果为 `0`）时，带 `asn` 条件的规则一律不匹配，请求继续往后匹配或直接走 `default`——新上线规则请配 `default: allow` 或 `challenge` 先观察，别拿不完整的库直接盲目 `deny`。ASN 合法范围是 `1..4294967295`，写 `0` 或超出范围会在策略校验时直接报错。`serve` 会把 `.mmdb` 整个读进内存（不用 mmap，磁盘换文件不会让在途请求崩溃），`SIGHUP` 时随策略一起原子重读；重读时如果 `.mmdb` 文件损坏或读不到，整次重载被拒绝，旧策略和旧库继续工作。完整规则与离线回放口径见 [`docs/policy-schema.md`](docs/policy-schema.md)。

#### 国家匹配、本地 CIDR 名单与蜜罐（v0.10.0）

- **国家匹配：** 传 `-geoip-country /path/GeoLite2-Country.mmdb` 后，规则可用 `match: { country: [CN, US] }` 匹配 `country.iso_code`；没挂库或库里查不到该 IP 一律不匹配。`blink check -country CN` 不用数据库文件就能模拟国家。
- **本地 CIDR 名单：** 顶层 `lists:` 声明相对策略目录的名单文件（≤ 4 MiB，符号链接逃逸与 `..` 路径越界一律拒收），规则用 `match: { ip_list: [名字] }` 二分查找匹配。`SIGHUP` 原子热加载：名单文件写坏时整次重载拒绝执行，旧策略和旧名单继续生效。
- **可选开启的蜜罐：** `-honeypot` 只在 blink 自己的挑战页上放一条 CSS 离屏隐藏的诱饵链接（上游真实 200 页面绝不动一字节），`/trap/...` 直接返回约 195 字节、零链接零脚本的固定静态诱饵页，绝不回源。踩中者按 IPv4 `/24`、IPv6 `/64` 前缀在内存有界表内记 `-honeypot-ttl`（默认 30 分钟）的声誉，再用 `match.honeypot` 喂给 `thresholds` 权重或规则。已持有 pass cookie 的访客永远豁免，也不做递归链接/文案农场。
- **`blink robots2policy`：** 把 `robots.txt` 里指定 User-agent 组的规则转成策略（`-out`）或给 `import:` 引用的 `-fragment`，`*` 与 `$` 精确转义转换，Allow 排在 Disallow 前面。

完整 flags、安全边界和示例见 [`docs/honeypot-and-lists.md`](docs/honeypot-and-lists.md) 与 [`examples/honeypot/`](examples/honeypot/)。现在 `SIGHUP` 还会一并热重载 `-geoip-country` 数据库和所有 CIDR `lists:` 文件。

#### 范围表热刷新

用 `-verifiers` 指向一份 JSON 范围表，就可以不依赖内置快照、按自己的节奏（cron、配置管理或 init 容器）更新文件，而 `blink` 不用重启就能让策略里的 `verified` 规则用上新表。

不用重新编译二进制就能生成这张表的命令是 `blink verifiers -update`：

```bash
blink verifiers -update -o /etc/blink/verifiers.json          # 原子替换文件（先写临时文件再 rename）
blink verifiers -update -o - > verifiers.json                 # JSON 写到标准输出，进度信息走标准错误
```

默认要求**全部** provider 都拉取成功；只要有一家重试后仍失败，就一个字节都不写，旧文件原样保留。显式加 `-allow-missing` 才会只写出拉成功的 provider，而且 `serve` 热刷新时仍会拒绝缺了策略 `verified` 规则所引用 provider 的表。文件写出前还会用 `verify.Parse` 自检一遍，保证写出去的一定能被 `blink` 加载。

放进 `/etc/cron.d/blink-verifiers` 的例子：每小时整点后第 17 分钟刷新一次，配合 `serve -verifiers ... -verifiers-poll 5m` 在下一次轮询自动换上新表：

```cron
17 * * * * root /usr/local/bin/blink verifiers -update -o /etc/blink/verifiers.json >/dev/null 2>&1
```

- **热刷新。** `-verifiers-poll`（默认 `1m`，设为 `0` 关闭轮询）检查文件内容有没有变，变了就通过一次原子指针替换换上新表：正在处理中的请求仍用旧表判完，策略文件本身不会重新编译，判定路径上也不产生任何网络请求。`SIGHUP`（`systemctl reload blink`）会先重读范围表、再重读 `policy.yaml`。
- **只换安全的表。** 候选表必须解析合法、且仍然包含当前策略 `verified` 规则引用到的每一个范围表 provider，才会被换上。比如某条规则依赖 `gptbot`，新表却把 `gptbot` 删了，这次替换会被**拒绝**（`refused`）并继续用旧表——否则那条规则在内存里照样存在，却永远匹配不到。反向 DNS 的 provider 和 `challenge` 本来就不在范围表里，不会触发误拒绝。文件读不到或 JSON 格式损坏记为 `failed` 并保留旧表，同一份损坏内容不会每个周期重复刷日志；改一下文件会触发下一次尝试，`systemctl reload blink` 也可以强制重查当前文件。
- **过期提醒。** 启动时、每次换上新表后，以及此后每天一次，只要快照的 `generated` 日期比 `-verifiers-max-age`（默认 `2160h`，即 90 天；设为 `0` 关闭提醒）还老，日志就会打一条 `WARNING`。`blink verifiers` 也会打印 `snapshot age`，超过 90 天时附上同一句提醒。
- **指标。** `/metrics` 提供 `blink_verifiers_snapshot_timestamp_seconds`（可直接配告警：`time() - blink_verifiers_snapshot_timestamp_seconds > 90 * 86400`）、`blink_verifiers_providers` 和 `blink_verifiers_reloads_total{result="ok|refused|failed"}`。

如果用 systemd 自带的 `deploy/blink.service` 管外置表，建议放在 `/etc` 下，避开单元文件里 `ProtectSystem=strict` 和 `ProtectHome=yes` 的限制：

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/blink serve -policy /etc/blink/policy.yaml -listen 127.0.0.1:9100 -log /var/log/blink/decisions.jsonl -verifiers /etc/blink/verifiers.json -verifiers-poll 1m


它能证明的范围很窄，值得说清：这条连接来自服务方声明的地址。它不证明意图。

### 不公布网段的服务方：反向 DNS

百度和 Yandex 不公布机器可读的网段 JSON（Yandex 官方明确说明其地址变化频繁），两家给出的核验办法一样，也是 `verified` 对 `baiduspider` 和 `yandexbot` 使用的规则：

- `baiduspider`：PTR 主机名必须以 `.baidu.com` 或 `.baidu.jp` 结尾（[百度官方说明](https://ziyuan.baidu.com/college/articleinfo?id=1002)）；
- `yandexbot`：必须以 `.yandex.ru`、`.yandex.net` 或 `.yandex.com` 结尾（[Yandex 官方说明](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots)）；
- 把这个主机名正向解析一次，解析出的地址里必须包含这次连接的源 IP。后缀前面那个点不能省：否则 `notbaidu.com` 也会被当成百度的主机名。

**判定线程永远不等 DNS。** `verified` 只读内存缓存：查范围表的规则仍然是微秒级，加 rDNS 规则也只多一次内存查找。缓存里没有这个地址时：

1. 这一个请求先按「未核验」处理，落到后面的规则（比如策略包里的 `search-engine-fakers`）；
2. 后台排一次查询——同一新地址上的并发请求合并成同一次查询，队列长度和并发 worker 数都有上限。

查询落进缓存后，后续请求直接命中。shadow 模式下你会看到：一个新爬虫地址的第一条日志记的是兜底规则，紧接着的几条变成核验通过的规则。这是缓存预热，不是规则抖动。`blink check` 是一次性命令，它会当场同步查完再给结论，不会拿冷缓存说事。

缓存按结果类型分三种 TTL，假主机名刷不爆 DNS，解析器抖一下也不会把真爬虫关一小时：

| 结果 | 默认 TTL | 启动参数 |
|---|---|---|
| 正反向核对一致，确认是真身 | 12h | `-rdns-ttl` |
| 查到了，但后缀或正向地址对不上 | 1h | `-rdns-negative-ttl` |
| DNS 报错或超时 | 1m | 固定短 TTL |

缓存容量上限 65536 条；满了且没有过期项时，宁可丢掉新条目也不挤掉已经焐热的条目。`/metrics` 里有 `blink_rdns_cache_entries`、`blink_rdns_answers_total{result="verified|mismatch|error|cold"}`、`blink_rdns_dropped_total` 和 `blink_rdns_refreshes_total` 可以盯这件事。

## 接进 nginx

<img src="assets/drawings/where-it-sits.zh.png" width="960" alt="手绘卡片：两条接入路线，前面有 nginx 就走 auth_request，没有就用 -proxy-upstream">

```nginx
location = /_blink {
    internal;
    if ($blink_solved) { return 204; }   # 验证页种的 cookie，见下面「一份把圈走完的验证页」
    proxy_pass http://127.0.0.1:9100/check;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Real-IP      $remote_addr;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-UA  $http_user_agent;
    proxy_set_header X-Original-Host $host;
    proxy_connect_timeout 200ms;
    proxy_read_timeout    1s;
}

location / {
    auth_request /_blink;
    error_page 401 = /_challenge?next=$uri;   # 对应 examples/forward-auth/challenge.html
    error_page 403 = @blink_denied;
    error_page 500 502 503 504 = @blink_down;   # 判定服务挂了，站点照常开
    proxy_pass http://127.0.0.1:8081;
}

location @blink_down { proxy_pass http://127.0.0.1:8081; }   # 与上面同体，只是不带 auth_request
```

完整版在 [`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf)，里面写了三个接线上的坑：`try_files` 比 `auth_request` 先跑，所以判定要挂在最终吐内容的那个 location 上；兜底 location 的 `try_files` 末项不能写成 URI，否则服务一挂访客会被跳走；前面套了 CDN 时，必须先用 `real_ip` 把 `$remote_addr` 还原成访客，否则每一条判定都是对 CDN 的判定。

**转发头只从可信来源采信。** `-trusted-proxies` 默认只有回环，刚好覆盖「nginx 和 gate 在同一台机器」这种常规部署；其他来源一律按它自己连上来的地址判，发一个 `X-Real-IP: <你白名单里的地址>` 也换不到放行。同理，为了让 Cloudflare 能用而把 `-trusted-proxies` 放宽到 `0.0.0.0/0` 是不行的——那等于把白名单交给任何人，正确做法是在 nginx 里先还原真实 IP。

Caddy 用 `forward_auth` 十几行就能接：[`examples/forward-auth/Caddyfile`](examples/forward-auth/Caddyfile)。

Traefik 和 Envoy 的接法不一样，抄配置之前先看清差在哪：

| 代理 | gate 实际收到什么 | 需要做什么 |
|---|---|---|
| nginx `auth_request` | `GET /check`，页面在 `X-Original-URI` 里 | 上面那几行 `proxy_set_header` 之外的都不用 |
| Traefik `forwardAuth` | `GET /check`，就是把配置里的地址原样拿去过；路径不会拼在后面，页面在 `X-Forwarded-Uri` 里 | 把 Traefik 加进可信来源，否则这些头一概不采信 |
| Envoy `ext_authz` | `GET /check<原路径>`，`path_prefix` 拼在前面，页面就在路径里 | 开 `-any-path`，它会在路径规则之前把这个前缀摘掉 |

两份配置都放在示例里，注释是完整写出来的：[`examples/forward-auth/traefik.yml`](examples/forward-auth/traefik.yml)、[`examples/forward-auth/envoy.yaml`](examples/forward-auth/envoy.yaml)。容易踩的就这几处：

- **`-trusted-proxies` 必须包含代理本身。** 这三种代理都是把访客地址装在头里告诉 gate 的，而不可信来源的头一律不看。同机部署就是回环，默认已覆盖；代理跑在容器里，那就是它的网桥地址。
- **Traefik 不转发 401 的响应体。** 状态码会到访客手里，响应体被丢掉，所以验证页得靠 Traefik 的 `errors` 中间件（Envoy 则是 `local_reply_config`）来出，gate 写进响应里的东西到不了。
- **Envoy 默认几乎不转头发。** 只有 `allowed_headers` 里列了 `User-Agent` 和 `X-Forwarded-For`，gate 才收得到；不然每条请求都是拿空 UA 和 Envoy 自己的地址在判。
- **判定服务出错不等于判定。** Envoy 把 gate 的 5xx 当错误，落到 `status_on_error`（默认 403）；`failure_mode_allow` 默认 false。两个默认值都是对的，示例里显式写出来，是为了让它们一直是对的。

完整示例选型总览见 [`examples/README.md`](examples/README.md)（涵盖所有反代、蜜罐、规则包、品牌包与插件示例的一页对照表）。除了改 nginx 配置片段，仓库里给了多套完整的部署示例（在 `examples/` 下），外加一套 Helm Chart：

- [`examples/docker/`](examples/docker/) — Docker Compose 跑 nginx + blink-gate：多阶段构建出 distroless 非 root 镜像，启动前先用 `blink check -validate` 把住策略关；签名密钥走 Docker secret 挂载，容器设了 `read_only: true`、`cap_drop: [ALL]`，内置挑战页在固定网桥上跑通。
- [`examples/k8s/`](examples/k8s/) — Kubernetes 同 Pod sidecar 清单：blink-gate 只监听 Pod 回环 `127.0.0.1:9100`，旁边跑非 root 的 nginx-unprivileged；策略放 ConfigMap、密钥放 Secret，带只读根文件系统和健康探针。
- [`examples/haproxy/`](examples/haproxy/) — HAProxy Lua 子请求：直接用 HAProxy 自带的 `core.httpclient()`（不需要 luarocks 装第三方库），把 `403` 拒掉、`401` 跳到 `/challenge`，挑战页本身反代给 blink，同时写明超时时的 fail-open / fail-closed 切换位置。
- [`examples/proxy/`](examples/proxy/) —— **不需要 nginx** 的一键反代模式（`-proxy-upstream`）：直接拉官方 GHCR 镜像在 `18080` 端口起一套完整栈（另附无 Docker 的 `run-local.sh`），演示按规则设置 `challenge:` 难度/方式和 `thresholds.tiers` 分数区间。
- [`integrations/openresty/blink_gate.lua`](integrations/openresty/blink_gate.lua) 与 [`examples/openresty/`](examples/openresty/) — OpenResty（ngx_lua）连接器：用 `ngx.location.capture` 请求内部 `/check` location（不依赖任何外部 Lua 库）。相比 `auth_request` 固定发 GET 子请求，它直接传真实的 `X-Original-Method` 和带 query 的 `X-Original-URI`，所以 `match.method` 和 `match.query` 开箱即用；支持 `on_error: "pass"|"deny"` 故障策略、`challenge_url` 和 `skip_uri_patterns`。
- [`charts/blink-gate/`](charts/blink-gate/) — Helm Chart：把 blink-gate 作为独立 Deployment + ClusterIP Service 部署，供集群内外的 nginx 或 Ingress 通过 `auth_request` 调用。默认 shadow 策略，支持 `packs` 片段、`existingSecret` 或直接给挑战密钥（绝不会在每次 upgrade 时随机换密钥）、ConfigMap 范围表配合 `-verifiers-poll` 热刷新、非 root 只读安全上下文以及可选 `NetworkPolicy`。在 GitHub Actions 手动触发 `Charts` workflow 并勾上 `publish=true` 时，会以 OCI 格式发布到 `oci://ghcr.io/tianjinhan/charts/blink-gate`（安装方式见 [Chart README](charts/blink-gate/README.md)）。CI 里跑 `helm lint`、Go 渲染断言和 `kubeconform -strict` 资源校验。

示例策略和清单都由 `go test ./examples/` 编译校验并测过 `/check`、`/challenge` 的 HTTP 契约；此外 CI 的 `e2e.yml` 会同时拉起两套真实服务栈跑端到端测试：一套是 Docker Compose 的 nginx 全栈，用 Playwright 真 Chromium 测普通浏览器直通、`GPTBot` 403、JS PoW 通关回跳、伪造 cookie 被拒、无 JS 问答兜底、禁 JS `metarefresh` 自动跳转与停留时长拦截、CSS 探针隔离和 method/query/header 组合规则；另一套是真实 OpenResty 容器，检查 `nginx -t` 和 Lua 模块加载、方法/query/header 规则、内置 `import:` 规则和突发限流。K8s 清单和 HAProxy Lua 配置在 CI 中做的是静态检查与 Go handler 契约测试，未在 CI 里连真实 K8s 集群或 HAProxy 进程，部署前请按各目录 README 验证。

## 一份把圈走完的验证页

gate 回一个 401 就把这次请求忘了。后面发生什么归入口那一层管，而最不能发生的事是：访客把验证做完了，回来又被拦一次。

[`examples/forward-auth/challenge.html`](examples/forward-auth/challenge.html) 就是用来把这个圈走完的：

1. nginx 问 gate，拿到 401，改把这个页面送出去。
2. 页面算一道工作量证明——2^19 次 SHA-256，笔记本上不到一秒——然后种一个 cookie。
3. 把访客送回他本来要的那一页。
4. nginx 看到 cookie，自己回 204，不再问 gate。

第 4 步是 [`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf) 里的一个 `map` 加一个 `if`。那个 `if` 里只有一句 `return`，这是 nginx 里唯一不会出岔子的 `if` 写法。换肤就是改页面顶上那几个 `--blink-*` 变量，其他的不用动。

上线之前先把这三件事想清楚：

- **这个 cookie 是共享密钥，不是对某个访客的认定。** 破解一次就能拿到它，然后可以一直重放到 `Max-Age` 到期，也可以随手转给别人。它抬高了批量的成本，但它不认人。
- **带着 cookie 的访客完全不再被判定，连 deny 规则也一起跳过。** 绝对不能出现在互联网上的东西，要放在更前面、在访问阶段就挡掉——`deny`、`geo`、单 IP 限速——那些是 nginx 自己的模块，比 `auth_request` 先跑。
- **cookie 的有效期就是策略的生效延迟。** 默认 7 天，也就是说今天加的规则，要等昨天通过了验证的那位访客的 cookie 过期，才会落到他身上。策略改得勤，就把 `Max-Age` 调短。

要针对具体某个访客做认定，那得放在自己的服务器上：签发一个带签名、带有效期的 token，在 nginx 里用 `secure_link` 验，上面这个 cookie 就让它当一句粗话——「这位付过力气」。

页面和 nginx 的接法在 nginx 1.18 上真跑过：401 变成页面、allow 与 deny 各自照常、带 cookie 时 gate 一次都没被调用、cookie 值不对会重新拦、gate 停掉站点照常开。

## 内置挑战页（Anubis 式体验，默认关闭，`-challenge` 开启）

加一个 `-challenge` 参数，同一个二进制就会自己托管验证页、验答案、签 cookie，不需要额外装服务，也不需要数据库。不加 `-challenge` 时，它的行为和上面完全一样。

<img src="assets/drawings/pass-cookie.zh.png" width="960" alt="手绘卡片：401 到 POST /challenge/verify、下发 blink_pass cookie、下一次 200，以及密钥轮换">

```bash
# 生成一把 32 字节随机密钥，放进只有 blink 用户可读的文件
openssl rand -base64 32 | sudo tee /etc/blink/challenge.key >/dev/null
sudo chown root:blink /etc/blink/challenge.key
sudo chmod 0640 /etc/blink/challenge.key

blink serve -policy /etc/blink/policy.yaml -listen 127.0.0.1:9100 \
  -log /var/log/blink/decisions.jsonl \
  -challenge -challenge-key-file /etc/blink/challenge.key
```

在 nginx 里整个闭环是这样走通的：

1. 策略规则（或 `default: challenge`）给出 `challenge`，nginx 把 `401` 内部重定向到 `/challenge?next=$uri`。
2. `/challenge` 直接反代给 blink-gate（这个 location 上写 `auth_request off`，别再套判定）。访客拿到一张带 HMAC 签名的**票据 ticket**（默认 90 秒有效）和一个在浏览器里算 `SHA-256(ticket + ":" + nonce)` 的页面。
3. 浏览器把算出来的 nonce 发到 `/challenge/verify`。服务端验票据签名、有效期、客户端网段前缀和哈希前导零位数，通过后种一个签名 cookie（默认名 `blink_pass`，`HttpOnly`、`SameSite=Lax`，原始请求是 HTTPS 时自动带 `Secure`）。
4. 页面跳回 `next`。nginx 照常把页面请求发给 `/check`，gate 自己验这个 cookie，并在规则写了 `verified: [challenge]` 的地方把它当成「已通过验证」。

把 `verified: [challenge]` 写进规则，放行已经验证过的访客：

```yaml
rules:
  - name: ai-training-bots       # 放在放行规则上面的 deny 规则，对拿着 cookie 的人也照样生效
    match: { ua: ["GPTBot", "ClaudeBot"] }
    action: deny
  - name: challenge-pass
    match: { verified: ["challenge"] }
    action: allow
```

可直接抄的现成文件：[`examples/policy-builtin-challenge.yaml`](examples/policy-builtin-challenge.yaml)（示例策略）和 [`examples/nginx-builtin-challenge.conf`](examples/nginx-builtin-challenge.conf)（nginx 完整接法，重点看 `/challenge` 上的 `auth_request off`）。从发页、出题、PoW/问答/metarefresh 到带 cookie 请求 `/check` 放行的整条链路都有 Go 集成测试覆盖（`make check` 会跑 `-race`），同时 CI 的 Playwright 工作流会在真实 Chromium 里跑通 `examples/docker` 的 nginx 完整链路（含禁 JS 验证）。

参数默认值和几个值得知道的点：

- **PoW 难度默认 19 bit，移动端自动降到 16 bit。** 19 bit 平均算约 52 万次 SHA-256，笔记本上不到半秒（我们的 JS 求解器在 Node 里实测约 0.2 秒），手机上要一两秒，所以手机默认走 `-challenge-bits-mobile` 16 bit（设成 `0` 表示手机也用 `-challenge-bits` 的难度，不加覆盖）。票据里签了它签发时的难度位数，客户端自己改低没用。
- **没开 JavaScript 的访客真的能通过，而不是收到一句「请开启 JS」。** 页面里同时内嵌了一个服务端出题、表单提交的问答卡：纯加减法、单词字母计数之类的小题，答案由票据里的随机种子确定性地算出来，服务端不用记状态。浏览器禁了 JS 时 `<noscript>` 会自动收起 PoW 卡片、只显示问答表单；JS 开着但脚本没跑完（或者访客不想等）也可以点页面上那颗「没有开启 JavaScript？点这里答题验证」按钮切过去。问答必须提交前至少停留 2 秒、按 IP 限流，通过后发的 cookie 有效期更短（默认 2 小时，`-challenge-quiz-ttl` 可调，PoW 默认 24 小时）——因为整数答案比算力哈希更容易被穷举。
- **cookie 绑定默认用 `ip`（按网段前缀容忍漂移）。** IPv4 绑 `/24`、IPv6 绑 `/48`：移动网络或者运营商 CGNAT 把地址末几位换掉时，读者不会被踢回验证页。想更严可以用 `-cookie-bind ip+ua`（连 User-Agent 一起绑），想放开跨网段就 `-cookie-bind none`。所有验证页的取 IP 逻辑和 `/check` 共用一套 `-trusted-proxies` 规则，不信陌生 peer 发来的 `X-Real-IP`。
- **密钥必须配，换钥匙也不把在线读者踢下线。** 只要加了 `-challenge`，就必须通过 `-challenge-key-file`、`-challenge-key` 或环境变量 `BLINK_CHALLENGE_KEY` 提供至少 32 字节的密钥，缺了直接拒绝启动，绝不退回内置共享 token。密钥文件一行一把（裸值或 `kid=value`，支持 base64 或 hex，`#` 开头是注释）。**第一把**负责签新票，**文件里所有钥匙**都用来验旧票。轮换时把新钥匙加到第一行，重启 `blink` 服务（钥匙只在进程启动时读；`SIGHUP` 重读 `policy.yaml`、`-packs-dir` 片段、`-verifiers` 范围表、`-geoip-asn` 与 `-geoip-country` 数据库、本地 CIDR `lists:` 名单文件和验证页品牌包），等超过一个 cookie 生命周期后再删掉旧行，访客全程无感。多用户机器上优先用 `-challenge-key-file`，避免密钥出现在 `ps` 命令行里。
- **一张卡片三种状态。** 插画、强调色和状态文案跟着进度走：先是全身水豚认真算题（旁边一行实时速率 `19 bits · 412 kH/s`），通过后换成同角色的开心版加一颗对勾，失败时是有点无奈的那张——同时出现「再试一次」按钮，自动重试改成三次上限加指数退避，不再无限重刷撞自己的验证限流。插画改由 `/challenge/art/<状态>.webp?v=<内容哈希>` 提供，不再塞进 HTML，页面更小、回访不用重下。`-challenge-theme capybara`（默认暖奶油色）或 `-challenge-theme clean`（不出插画、跟随系统深浅色）。
- **品牌包（`-challenge-brand-dir`）。** 指向一个目录，里面放 `brand.yaml`（主题、站名、页脚、`https:`/`mailto:` 联系链接、分语言文案）、`override.css`（叠在主题后面）以及 `working.webp` / `done.webp` / `fail.webp` 里的任意几张（也收 PNG）。`lang:` 把整页语言固定在包里，`footer_text` + `footer_by` + `footer_by_url` 组成页脚两行（署名默认纯文字，给了 https 链接才可点），全部都可选，全部都校验：magic bytes、单边 16–1024 像素、单图 512 KiB、解析后跑出目录的符号链接拒收、CSS 里出现 `</style>` 拒收。`SIGHUP` 整包原子替换，新包不合格就保留旧包继续服务。`blink brand init <目录>` 直接生成一个能用的包，`blink brand lint <目录>` 在上线前离线跑同一套校验（支持 `-json`，退出码 `0` 通过、`1` 校验失败、`2` 用法错误），`blink brand preview <目录>` 在本机回环上把三种状态和一次真实计算摆出来给你点。完整说明见 [`docs/challenge-brand.md`](docs/challenge-brand.md)，现成示例见 [`examples/brand/wink-sakura/`](examples/brand/wink-sakura/)。
- **按规则/按分数段分配难度（`challenge:` 与 `thresholds.tiers`）。** `action: challenge` 规则可以写 `challenge: {method: pow|quiz|metarefresh, bits: 4..30}`，`thresholds.tiers` 可以把不同整数分数区间映射到不同验证方式或难度。`/check` 用 HMAC 签名、绑定访客 IP 网段的 `X-Blink-Challenge-Hint`（60 秒有效）把这个规格交给 `/challenge`——在 nginx `location /` 里加 `auth_request_set $blink_hint $upstream_http_x_blink_challenge_hint;` 并把 401 改为 `error_page 401 = /challenge?next=$uri&hint=$blink_hint;`（仓库内置挑战示例已带好）。票据与刷新票据都按 hint 的 bits 签名，伪造 hint 只会回落到全局默认难度并忽略 `?method=`，`thresholds.deny` 永远优先于 `tiers`。详见 [`docs/tiered-challenge-and-proxy.md`](docs/tiered-challenge-and-proxy.md) 与 [`docs/policy-schema.md`](docs/policy-schema.md)。
- **浏览器禁用了 Cookie？直接明确提示，绝不空转。** 跑 PoW 前页面会先写入再删掉一个测试 Cookie。发现 Cookie 存不下来时，卡片直接切到 `fail`，给出专门的说明文案（品牌包里可用 `cookie_blocked` 键自定义）和刷新按钮，**不算题也不请求 `/challenge/verify`**，不会把访客困在无限重复验证里。
- **语言。** 浏览器要中文就给中文，否则英文，并且按 `Accept-Language` 的 q 值排序（`en;q=0.9, zh-CN;q=0.8` 拿到英文，`zh;q=0` 表示明确不要中文）。`-challenge-lang zh-CN|en|auto` 可以整站强制一种语言，品牌包还能逐条改写两种语言里的任意一句话。`-challenge-site-name` 自定义页面顶部站名。
- **页面安全和跳转安全。** 每次响应带独立 nonce 的严格 CSP（`default-src 'none'`，`script-src` / `style-src` 只放行当次 nonce，没有 `unsafe-inline`，外加 `connect-src 'self'`、`form-action 'self'`、`img-src 'self' data:`），以及 `Cache-Control: no-store`、`X-Robots-Tag: noindex, nofollow`。跳回的 `next` 只接受 `/` 开头且不以 `//`、`/\` 开头的相对路径（`/challenge` 自身和站外链接一律改写为 `/`），不会被人拿去做开放重定向钓鱼。发票和验票接口各自有按 IP 的令牌桶限速，触发后返回 `429` 并带 `Retry-After`。
- **已经过了验证的人不再重复算题。** 带着有效 `blink_pass` 再访问 `/challenge`，会直接 302 回 `next`（想手动重测可以带 `?force=1`）。
- **和上面静态参考页的核心区别。** 内置模式下，拿着 pass cookie 的人**每次页面请求仍然会过 `/check` 策略**：新加或收紧规则立即生效，排在 `challenge-pass` 上面的 `deny` 规则照样拦得住它。代价是已验证访客也要多走一次本地回环子请求（微秒级），换来的是判定权始终在 gate 手里。
- **meta refresh 自动跳转验证（不用 JS、也不用算题）。** 加 `-challenge-default-method metarefresh` 让 `/challenge` 默认 302 到这个页面，或者让访客自己访问 `/challenge?method=metarefresh&next=/...`。页面没有任何脚本：浏览器按 `<meta http-equiv="refresh">` 在 `-challenge-meta-min-dwell` 秒（默认 `4` 秒）后跳回 `/challenge/metarefresh?ticket=...`，由服务端核对票据签发时间满间隔后才发 pass cookie（有效期 `-challenge-meta-ttl`，默认 `1h`）。脚本瞬间抓页面再立刻请求跳转链接拿不到 cookie，只会拿到重新倒计时的新页面。它适合低成本挡掉不带浏览器的脚本，但不等同于 PoW 工作量证明，建议配合 `limits` 并把硬 `deny` 放在 `challenge-pass` 上面。
- **可选 CSS 探针（`-css-probe`）。** 开启后验证页会引用 `/challenge/css-probe.css`（此时 CSP 的 `style-src` 在 nonce 之外额外放行 `'self'`；关闭时 `style-src` 仍严格只用 nonce，CSS 接口返回 404）。该接口以 `Cache-Control: no-store` 返回一小段 CSS 并种下独立的 HttpOnly cookie `blink_css`（`-css-cookie-name` 可改名），每次取 CSS 都会刷新有效期。`match.css_load` 读取这个信号；`blink_css` 不能当 pass cookie 用，真 pass cookie 也不能冒充 `blink_css`。它只是弱信号（脚本也能顺手拉 CSS），建议和别的条件一起用，别单独当唯一防线。
- **观测和排障。** `blink report` 末尾多出一张 `challenge` 表（按 `pow` / `quiz` / `metarefresh` 分列的签发票数、通过数、失败数和通过率，以及 `/check` 里有效 cookie 放行次数），这些阶段事件不会混进上面按规则和 UA 统计的总数里。某个用户反馈「一直让我验证」时，跑一句 `blink report -explain 203.0.113.5 /var/log/blink/decisions.jsonl`，就能看到这一个 IP 按时间排列的每次判定和验证事件（签票、失败原因、拿到 `pow` 还是 `quiz` 的 cookie、之后访问是否放行），末尾汇总它通过了几次、失败几次；`-explain-limit` 控制最多打印多少行（默认 300，保留最新的）。Prometheus `/metrics` 同步提供 `blink_challenge_events_total{stage="issued|verified|failed"}` 和 `blink_challenge_cookie_passes_total{method="pow|quiz|metarefresh"}`。

## 一键反代模式（不用 nginx，`-proxy-upstream`）

如果你的应用前面还没有 nginx——或者只想一条命令把 blink-gate 架在本地服务前面试试——blink-gate 自己就能当反代：

```bash
# 每个请求都过 policy.yaml：401 在原网址直接渲染挑战卡片，放行的请求
# （连 Cookie、上游 Set-Cookie 和 WebSocket）原样转发到 http://127.0.0.1:8080：
blink serve -proxy-upstream http://127.0.0.1:8080 -listen 0.0.0.0:9100 \
  -policy policy.yaml -challenge-key-file /etc/blink/challenge.key

# 不传密钥时，反代模式会临时生成一个随机内存密钥并在日志里提示（重启后旧 Cookie 失效）。
```

- **`-proxy-upstream`** 只接受指向纯 `host[:port]` 的 `http://` 或 `https://`（禁止 URL 带账号密码、路径前缀或 query），且启动后固定，访客伪造 `Host` 头不能把它变成开放代理或 SSRF 工具。入站的 `X-Original-*` / `X-Forwarded-Uri` 会先剥掉；`X-Real-IP`、`X-Forwarded-Proto` 由 blink-gate 按连接与 `-trusted-proxies` 重新设置。监听端口上的 `/challenge`、`/healthz`、`/metrics` 与 `/check` 归 blink-gate 自己使用。
- **`-deny-status`（`200` 或 `403`，默认 `403`）：** 给 `deny` 判定返回一小段纯文本（绝不返回上游内容）。有些爱重试的爬虫对 `200` 比 `403` 更快死心。**`/check` 在任何情况下都仍然只返回 `200`/`401`/`403`**——`-deny-status` 绝不会改变 nginx `auth_request` 拿到的状态码（`auth_request` 看到 200 会当成放行！）。
- **`-preserve-referrer`：** 挑战页默认带 `Referrer-Policy: no-referrer`，通关跳回正文后分析后台就收不到访客原本是从哪个搜索引擎或社区点进来的了。开启后，外部来源的域名与路径（剥掉 query 和 fragment，只存 10 分钟）会先放在签名 HttpOnly Cookie 里，在通关后第一次正文文档跳转时回放给上游并清除；同时到达的 `/favicon.ico` 请求不会抢走它。默认关闭。

完全不需要 nginx 配置的一键 Compose 示例见 [`examples/proxy/`](examples/proxy/)（`docker compose up -d` 后打开 `http://localhost:18080`）。完整文档：[`docs/tiered-challenge-and-proxy.md`](docs/tiered-challenge-and-proxy.md)。

## 不起服务也能判一次

```bash
$ blink check -policy policy.yaml -ip 20.171.1.2 -ua "GPTBot/1.1" -path /novel/1
verdict=deny rule=ai-training-crawlers mode=shadow
```

加 `-host` 可以测 `match.host` 规则；加 `-pass pow|quiz|metarefresh` 可以模拟一个已经拿到验证 cookie 的访客。测新条件可以加 `-method`（默认 `GET`）、`-css-load`、可重复写的 `-header "Name: value"` 和 `-query key=value`（或者直接在 `-path "/api/x?preview=1"` 里带上 query）。打分策略命中分数计算时还会多打一行 `score=N`。

上线前或放进 CI 里把关时用 `blink check -validate -policy policy.yaml`：只编译校验策略（连同 `-packs-dir`、`-verifiers` 和 `-geoip-asn` 数据库文件一起检查），打印警告和一行摘要，有错就以非零码退出。不需要传 `-ip`，不做 DNS 查询，也不碰网络。

更进一步用 `blink check -doctor -policy policy.yaml`（可附加 `-proxy-upstream`、`-challenge-key-file`、`-trusted-proxies`、`-honeypot` 等服务端参数）做离线部署体检：专门抓「过完验证还一直跳验证页」的 pass cookie 死循环规则、`0.0.0.0/0` 信任代理伪造 IP、密钥文件权限过宽或写在命令行、缺 GeoIP 库或传错库、蜜罐/CSS 探针/插件 `on_error` 接线不一致等坑；加 `-doctor-json` 输出机器可读报告，有 FAIL 项退出码非零。`blink schema` 可导出策略 Draft 2020-12 JSON Schema（`schema/policy-v1.schema.json`）。v1 兼容承诺与哈希规则见 [`docs/v1-compatibility.md`](docs/v1-compatibility.md)，升级与灰度步骤见 [`docs/migration-to-v1.md`](docs/migration-to-v1.md)。

## 日志

一行一个 JSON，`jq`、`tail -f` 或报表脚本都能直接吃：

```json
{"ts":"2026-12-29T21:32:13+08:00","mode":"enforce","host":"example.com","ip":"20.171.1.2","peer":"127.0.0.1","ua":"GPTBot/1.2","ua_len":10,"path":"/writing/x","path_len":10,"verdict":"deny","enforced":true,"rule":"ai-training-crawlers","note":"训练型爬虫","policy":"3f9a1c0b7d24","latency_us":150}
```

这一行里有四点值得知道：

- `ip` 是被判定的地址，`peer` 是真正连上来的地址，只有采信了转发头时两者才不同。报表里这两个值一对不上，就是代理配错了，或者有人伪造。
- `ua` 和 `path` 分别最多 512、1024 字节，真实长度留在 `ua_len` / `path_len` 里：访客没法靠每个请求塞 8KB 头把磁盘写满。
- `policy` 是策略文件的短哈希，同时作为 `X-Blink-Policy` 返回，所以 `access.log` 和判定日志都能对上「当时是哪一版策略回答的」。
- `verdict` 是策略给的结论，`enforced` 是这次请求到底按结论处理了没有。灰度期间两者本来就该不一致，`X-Blink-Enforced` 把同一件事告诉 nginx。

写盘在后台协程里做，`/check` 不等磁盘；万一写不过来，是丢条目并计数，而不是拖慢页面加载，丢的计数一旦变化服务会打一行日志。字段逐项说明见 [`docs/policy-schema.md`](docs/policy-schema.md#9-what-lands-in-the-decision-log)。

## 读日志

`blink report` 把一份判定日志读成一份摘要，不需要数据库，也不需要面板：

```
$ blink report /var/log/blink/decisions.jsonl | head -20
decisions.jsonl  41882 records
span             2026-12-23 00:01 → 2026-12-29 23:59
mode             41882 shadow, 0 enforce  0 enforced

verdict
  verdict    records  share
  allow      41205    98.4%
  challenge  512      1.2%
  deny       165      0.4%

rules
  rule                  verdict    records  share  most common UA
  ai-training-crawlers  deny       165      0.4%   GPTBot/1.2 (94)
  heavy-content         challenge  512      1.2%   Mozilla/5.0 (512)
  default               allow      41205    98.4%  Mozilla/5.0 (38871)

top addresses
  20.171.1.2  118  0.3%
  ...

hours
  00–23  ▁▂▁▁▁▁▁▁▂▃▄▅▆▇█▇▆▅▄▃▂▂▁▁  peak 15:00 (3120)
  busiest   15:00 3120  ·  14:00 2988  ·  16:00 2901

checks
  ! 165 request(s) for robots.txt, sitemaps, feeds or /.well-known/ were not allowed (ai-training-crawlers 165). ...
  · All 41882 records came through 127.0.0.1, so the forwarded header was believed every time. ...
  · This log is shadow-only: nothing was blocked. ...
```

`blink report -explain <ip>` 用来排单 IP 问题：把这一个地址每次的判定结果和每次挑战阶段（签票、验证成功、失败原因）按时间排成一列，末尾汇总它拿到了几张 pass cookie、失败过几次，排查「一直循环弹验证」时比肉眼 grep 快得多。

想导出或分享报告时加 `-format json` 或 `-format html`：前者输出结构化 JSON，后者输出**单文件自包含 HTML**（纯内联 CSS 和进度条、带严格 `Content-Security-Policy`，不引用任何外部脚本、字体或统计代码）。配 `-out report.html` 原子写入（权限 `0644`，格式或日志读取出错时绝不覆盖已有文件）；`-anonymize-ip` 在统计前把客户端和对端 IP 归并为 IPv4 `/24`、IPv6 `/64` 网段（`-explain` 输出里的 IP 也会打码），`-refresh <秒数>` 给 HTML 页面加上定时自动刷新，方便盯 shadow 期流量。

`blink report -` 从标准输入读，日志可以直接 ssh 管道过来。最该看的是末尾的 checks：那几条都不是攻击，而是「看起来在正常工作」的配置错误——某条 deny 规则顺手把 `robots.txt` 也拒了、反向代理其实没在链路里、所有抓取都来自一个空 UA。

## 拿真实日志预演新策略

v0.6.0 起的日志多了 `http_method` 和 `css_load` 字段，回放时 `match.method` 和 `match.css_load` 会按记录原值判断；带 `method`（`pow`/`quiz`/`metarefresh`）的通过记录也会恢复 `verified: [challenge]`。回放 `limits` 时按每条日志的 `ts` 时间戳模拟时间流逝；header 值和 query 串因为刻意不落日志、旧版日志又没有 `http_method`，这些缺失条件在回放里不会匹配，回放输出的 `notes:` 里会明确写出这一点。

`blink check` 一次只判一条请求；`blink replay` 会把候选策略放到你已有的决策日志上跑一遍，对比「当时命中的判定」和「现在这套策略会怎么判」：

```bash
blink replay -policy candidate.yaml -packs-dir /etc/blink/packs \
  -log /var/log/blink/decisions.jsonl -top 15

# 或者通过 ssh 直接管道读远端日志：
ssh web1 tail -n 200000 /var/log/blink/decisions.jsonl | blink replay -policy candidate.yaml -log -
```

输出包括判定转移矩阵（日志里的 `allow` / `challenge` / `deny` 对照候选结果）、判定变化总数（拆开列出「原本放行、现在会被挑战或拒绝」和「原本被拦、现在放行」），以及变化最多的规则对。挑战页签发票据、验证成功或失败这类生命周期事件（带 `stage` 字段的记录）和坏行会单独计数跳过，不当成普通页面访问混进比例。当时带着有效 pass cookie 通过的请求（日志里 `method` 是 `pow` 或 `quiz`）回放时会按满足 `verified: [challenge]` 还原，保证放行规则看到的情形和线上一致。

离线回放的边界（都是有意设计）：

- **不查 DNS。** 回放过程完全不发 DNS 查询，所以反向 DNS 核验的服务方（`baiduspider`、`yandexbot`）在回放里一律按未通过核验算；按网段核验的服务方默认用二进制内置快照，想换新快照就加 `-verifiers <文件>`。
- **不模拟灰度比例。** 报告算的是策略计算出的动作，不是代理最终执行的响应；候选策略是 `shadow` 模式时，报告末尾的 notes 会明确提醒这一点。
- **不改日志。** 只读输入文件（`-log` 传 `-` 时读标准输入），不往原日志里写任何东西。

### 直接回放 nginx 访问日志（v0.10.1）

除了 blink 自己的 `decisions.jsonl`，`blink replay` 也能直接回放 nginx / Apache 访问日志——还没接 blink 之前，就能拿真实流量先评估候选策略：

```bash
# 默认 combined / nginx 自带 main 格式（支持明文、.gz 压缩文件，或 - 读标准输入）：
blink replay -policy candidate.yaml -log-format nginx-combined -log /var/log/nginx/access.log

# 推荐做法：用 blink logfmt 生成结构化 JSON 日志格式，再用 nginx-json 回放：
blink logfmt   # 输出 log_format blink_json escape=json ...，粘贴到 nginx 的 http{} 块里
blink replay -policy candidate.yaml -log-format nginx-json -log /var/log/nginx/blink-access.json

# 自定义 nginx log_format 模板（支持 $remote_addr、$request_uri、$http_user_agent 等变量）：
blink replay -policy candidate.yaml -log-format-string '$remote_addr $request_method $request_uri "$http_user_agent"' -log access.log
```

访问日志回放会给出候选动作比例表、nginx `$status` 与候选动作交叉表（一眼看出正常 `200` 页面里有多少会被误挑战）以及导致 challenge / deny 最多的规则排行。和 `decisions.jsonl` 回放相比，访问日志自带的 **URI query 串会参与 `match.query`**，自定义格式或 `nginx-json` 里的 `http_*` 变量也会参与 `match.headers`。解析不了的坏行只计入跳过数，绝不会中断运行；gzip 文件靠文件头自动识别。边界同样明确：原始访问日志里没有 blink pass cookie、`css_load`、蜜罐标记和 blink 当时的判定结果，这些字段一律按未携带处理，rDNS 核验规则仍然不查 DNS；`-xff` 可在日志 `remote_addr` 是代理地址时取 `X-Forwarded-For` 第一个 IP 当客户端（仅限边缘层会覆写 XFF 的环境，防伪造）。

## 慢慢开闸

<img src="assets/drawings/turn-it-on-gradually.zh.png" width="960" alt="手绘卡片：shadow、按比例、enforce 三级台阶，每一级该看什么">

转 enforce 的那一刻，日志里不会有任何变化。所以第一件正经事是：先只对一小部分人生效。

```yaml
mode: enforce
enforce_ratio: 0.05     # 对稳定抽出的 5% 地址生效，其余照旧只记日志
```

抽样是访客地址的哈希，所以一个访客要么一直在样本里、要么一直在样本外——不会出现翻一页就撞墙这种事——以后加规则也不会把谁重新洗进洗出。`enforce_ratio: 0` 是纯演练，日志里一直写 `enforced: false`；`1` 是默认值。

把比例往上调、`systemctl reload blink`，然后看 `blink report` 和 `/metrics`：

```
$ curl -s localhost:9100/metrics | grep blink_
blink_decisions_total{enforced="true",rule="ai-training-crawlers",verdict="deny"} 812
blink_decisions_total{enforced="false",rule="ai-training-crawlers",verdict="deny"} 15471
blink_policy_reloads_total{result="ok"} 3
blink_policy_mode{mode="enforce"} 1
```

`/metrics` 是 Prometheus 文本，和数据面 `/check` 同一个监听端口。单次判定耗时指标 `blink_decision_duration_seconds` 从 `v0.5.0` 起已从带分位数的 summary 改成固定桶直方图（`0.00001` 即 10µs 到 `0.01` 即 10ms 共 10 个桶），可以直接用 `histogram_quantile()` 算延迟 SLO；`_sum` 和 `_count` 指标名不变（如果原来按 summary 分位数配了告警，需要改成 `histogram_quantile`）。在 nginx 里把这个 location 设成 internal，或者只从本机抓：它报的正是门对每个人做了什么，对被判定的一方来说是侦察材料。

计罚账本和手动封禁也各有独立指标：`blink_behavior_entries`、`blink_behavior_penalties_total{source}`、`blink_behavior_escalations_total{to}`、`blink_manual_bans{action}` 与 `blink_manual_bans_total{event}`；没开 `behavior:` 或 `-admin-socket` 时也会按零值导出，计数在 `SIGHUP` 热重载后保留。
现成的 Grafana 面板（`integrations/grafana/blink-gate-overview.json`）和 Prometheus 告警规则（`integrations/prometheus/blink-gate-alerts.yml`）覆盖了上面这些指标，包括验证挑战漏斗、行为计罚与手动封禁、重载失败、范围表过期与日志丢弃；导入与接入步骤见 [`docs/observability.md`](docs/observability.md)。

开闸前还有最后一件事：确认那个验证入口是真的。401 落到 404 上，就是一道带洞的墙。示例页就是拿来当那个入口的，代价写在上面「一份把圈走完的验证页」那一节里。

### 安全调优、单规则灰度与主动行为计罚

下面四个策略字段都是 `version: 1` 上的纯增量可选字段——不配它们的旧策略，编译后的 hash 和判定结果与之前完全一致。完整说明见 [`docs/policy-schema.md`](docs/policy-schema.md#28-ignore_rules--disable-named-rules-without-editing-fragments)（§2.8、§2.9、§3，英文参考）和示例文件 [`examples/policy-tuning-behavior.yaml`](examples/policy-tuning-behavior.yaml)。

- **`exclude:`（写在单条规则上）** — 字段和 `match:` 完全一样。只有 `match` 命中**且** `exclude` 未命中时，这条规则才生效，不用在规则表最上面放一条全局 allow 去让开例外（那样会把后面的规则一并短路）。
- **`ignore_rules:`（顶层）** — 在 `import:` 展开和 `-packs-dir` 合并**之后**、编译之前，按最终规则名删掉指定规则，对本条内联规则、内置包、本地片段和规则包里的规则都有效。名字写错或上游包删了对应规则只输出 warning，不会阻塞加载或热重载。只允许写在基础策略文件里。
- **`simulation:`（写在单条规则上）** — 写 `true`（或 `0`）是**影子模拟**：规则照常判定，命中记录写进 `Verdict.Simulated`、`/check` 响应头 `X-Blink-Simulated`、决策日志的 `simulated` 数组、`blink admin rules` 计数和 `blink test` 覆盖率，但**不改变本次请求的裁决**，继续走后面的规则或 `default`。写 `0.2` 或 `{ratio: 0.2}` 是**单规则灰度**：按 `<规则名, IP>` 的确定性哈希抽出稳定 20% 的客户端真正执行这条规则，其余 80% 照常放行到后续规则、同时把「本来会命中」记成 simulated。同一个 IP 对同一条规则永远要么在样本内、要么在样本外。

```yaml
rules:
  - name: challenge-new-scrapers
    action: challenge
    simulation: 0.1              # 单规则灰度：对稳定抽出的 10% IP 生效，其余只记录候选命中
    match: { ua: ["(?i)scrapy"] }
    exclude: { verified: [googlebot, bingbot], path: ["^/public/"] }
```

**`behavior:` — 主动计分与随时间衰减的处罚。** 给每个客户端维护一个内存中的动态罚分：蜜罐新命中（默认 +10，只在本次请求真正踩中陷阱时加，不因缓存的蜜罐标记反复加分）、内置挑战页解题失败 `challenge_fail`（默认 +10，需开 `-challenge`）、触发 `limits` 限速 `rate_limit`（默认 +5）和策略拒绝 `deny`（默认 +5，`challenge` 默认 0 不加分）各自累加，每过一个 `half_life`（默认 `10m`，最短 `1s`）分数减半。分数达到 `thresholds.challenge` 时把非拒绝裁决升级为 `challenge`（规则名记作 `behavior-challenge`），达到 `thresholds.deny` 时升级为 `deny`（`behavior-deny`）。防护误伤和反馈循环的细节都已内置：原本的 `deny` 不会被降级；本次加分在阈值升级**之前**按 `rules + limits` 的原始裁决计算，不会因为已经被行为封禁而每次重试又叠加罚分；持有有效 pass cookie 的访客和 `exempt_paths` 匹配路径既不计分也不受处罚；32 分片有界表满员时只清理已衰减的死条目，随机 IP 洪泛冲不掉真实罚分。行为分和手动封禁在 `SIGHUP` 热重载后保留、进程重启后清空。分数会出现在 `/check` 的 `X-Blink-Behavior-Score` 响应头和日志 `behavior_score` 字段里；离线可用 `blink check -event honeypot -event challenge_fail ...` 注入事件预演。

**`blink test` 新增字段：** `request.events: [honeypot, ...]` 注入行为事件、`request.advance: 5m` 推进测试时钟（验证半衰期衰减），以及 `expect.simulated_rule: <规则名>` 断言某规则以模拟方式命中；模拟命中的规则同样计入规则覆盖率。仓库自带套件在 `tests/tuning-behavior.test.yaml`，可直接运行 `blink test tests/tuning-behavior.test.yaml`。

### 本机管理接口与 `blink admin`（只走 Unix socket，不暴露到网络）

给 `blink serve` 加 `-admin-socket /run/blink/admin.sock` 才会开启管理接口。它**只监听一个 Unix domain socket**：父目录权限 `0750`、socket 权限 `0660`、路径已存在但不是 socket 文件时拒绝覆盖；管理路由永远不会挂到对外的 `-listen` HTTP 服务上（有测试断言公网路径拿不到管理 JSON）。不传 `-admin-socket` 时完全不开启。

```bash
blink admin -socket /run/blink/admin.sock status
blink admin -socket /run/blink/admin.sock rules      # 查看每条规则的 decided / enforced / simulated 计数
blink admin -socket /run/blink/admin.sock ban 198.51.100.23 -ttl 30m -reason "扫描 .env"   # 也支持 CIDR、-action challenge
blink admin -socket /run/blink/admin.sock bans       # 当前手动封禁列表 + 分数最高的行为记录
blink admin -socket /run/blink/admin.sock unban 198.51.100.23    # 解封单个，或用 -all 清空手动封禁
blink admin -socket /run/blink/admin.sock reset 198.51.100.23    # 清零单个行为分，或用 -all 清空
# 任意子命令加 -json 可输出原始 JSON，方便写运维脚本调用。
```

使用与边界说明：手动封禁产生 `admin-ban` 裁决（支持 `deny` 或 `challenge`），在策略规则**之前**判定，所以对持 pass cookie 的访客同样生效；但真正在线上拦截仍受服务本身的 `mode` 和 `enforce_ratio` 门控——策略处于 `shadow` 时封禁只记日志不拦截（`ban` 命令的输出里也会明确打印这一行提示）。手动封禁时长默认 `30m`（最大 `720h`），最多同时保留 4096 条活跃记录。行为分和手动封禁在 `SIGHUP` 后保留、进程重启后清空。多条封禁重叠时按**最长前缀优先**处置（`198.51.100.0/24` 里再单独封 `198.51.100.23/32`，这台机器就按 `/32` 的处置生效，删掉后又回到 `/24`），IPv4-mapped IPv6 目标短于 `/96` 会直接报错，不会存成一条永远匹配不上的封禁；同一个 `-admin-socket` 上已有 `blink serve` 在监听时，第二个进程会被拒绝启动，而不是把路径抢走。接口的访问控制就是这台机器上的文件权限：谁能在系统上打开这个 socket 文件，谁就能管理 blink，因此建议用 systemd 的 `RuntimeDirectory=blink` 和 `Group=` 把目录属组收窄到运维账户。

## WebAssembly 插件（Rust、C、TinyGo）

正则规则不够表达时，可以用 C、Rust 或 TinyGo 写自定义判定逻辑，编译成 `.wasm` 挂到规则上。插件由内置的纯 Go wazero 运行时直接在进程内执行，不引入 cgo，单文件静态二进制和 distroless 镜像照旧自包含。

```yaml
plugins:
  - name: webhook-guard
    wasm: plugins/tinygo_webhook_guard.wasm
    config: my-shared-secret
    on_error: skip            # 超时或异常时的回退：skip（默认）/ allow / challenge / deny
rules:
  - name: webhook-guard
    plugin: webhook-guard
    match: { path: ["^/webhook/"] }   # 可选：不写 match 就对走到这条规则的请求都调用插件
    action: challenge
```

插件返回 `skip`（本条不匹配）、`match`（按规则自身的 `action` 或 `weight` 处理），或直接返回 `allow`/`challenge`/`deny`。模块只预编译一次，每次调用都在全新的独立实例上运行，单个实例内存上限 16 MiB，带超时兜底；`SIGHUP` 热重载遇到坏插件会拒绝切换并继续沿用旧策略。不配 `plugins:` 的策略，hash 与原来完全一致。

三种语言的 SDK 与可编译示例分别见 `sdks/c`、`sdks/rust`、`sdks/tinygo` 和 `examples/plugins/`，一条 `bash scripts/build-wasm-plugins.sh` 全部编出。完整 ABI 与用法见 [docs/wasm-plugins.md](docs/wasm-plugins.md)。

## 限制

- 内置验证页默认不开。不加 `-challenge` 时，401 仍然交给你原本在跑的验证入口（`examples/forward-auth/` 那份静态示例页照常可用）；加了 `-challenge`，gate 在同一个端口上顺便服务 `/challenge`，nginx 侧把 `error_page 401` 指过去就行。
- ASN 匹配（`match.asn`）需要你自备 MaxMind 的 ASN `.mmdb` 文件并用 `-geoip-asn` 传入，仓库不打包也不自动下载。没挂数据库或库里查不到该 IP 时 `asn` 条件不匹配；国家级匹配（`match.country`）现已支持，用单独的 Country 数据库加 `-geoip-country` 传入（见下文）；城市级匹配未内置。
- 服务端不建会话表、不存状态。内置 pass cookie 是自带 HMAC 签名的票据，gate 每次收到 `/check` 用密钥环现场验签名、有效期和绑定前缀。想让某张票提前失效，做不到精确到单张拉黑（没有服务端黑名单要维护），只能收紧规则或轮换密钥（轮换第一把钥匙不会让老访客失效，删掉旧钥匙会让持旧钥匙签发 cookie 的所有人一起失效——这是用「一键全员下线」换来的无状态）。
- 图片和静态资源默认不经过判定：一个页面几十个资源，逐个判都要多一次子请求。护页面，不护像素。
- `limits` 桶和 CSS 探针状态都在单个进程内存里：多副本部署时每个副本各自计数，不共享桶余量。`blink_css` 是粗粒度的浏览器行为信号，不是身份凭证。
- `behavior` 行为分与手动封禁同样只存在单进程的有界内存表里：多副本之间不共享，进程重启清空，`SIGHUP` 热重载保留。持 pass cookie 的访客不参与行为计分。
- 大部分判定依据仍是请求自己声称的身份，例外有两处：连接上来的地址对 `-trusted-proxies` 校验，`verified` 拿服务方公布的网段校验声称本身。自称浏览器 UA 的爬虫还是会被当成浏览器；目前支持网络核验的是网段表里的九家（含 `applebot` 和 `duckduckbot`），加上走反向 DNS 的 `baiduspider` 和 `yandexbot`。

## 路线

- `v0.1` — 策略引擎、`/check`、JSONL 决策日志、shadow 模式
- `v0.1.1` — 转发头的可信边界、日志背压、每条记录带策略哈希、默认规则保证 `robots.txt` 可达
- `v0.2` — `blink report`、`enforce_ratio` 灰度、SIGHUP 热重载、`/metrics`、策略包、Caddy `forward_auth`、按官方网段核验的 `verified`
- `v0.3` — 给不公布网段的服务方补反向 DNS、`-any-path` 与 Traefik / Envoy 配置、一份参考验证页
- `v0.4` — `-challenge` 内置挑战页（PoW、能真正提交的免 JS 问答兜底、多密钥轮换、`capybara` / `clean` 两套主题、默认按 `ip` 网段绑 cookie）；`match.host` 域名匹配；`make bench` 基准测试与 README 实测数据；推送 tag 自动发版并注入版本号；`report` 挑战漏斗与 `-explain`；范围表运行期热刷新（`-verifiers-poll`）与快照过期提醒
- `v0.5` — 可叠加规则片段（`-packs-dir`）、拿历史日志预演策略的 `blink replay`、`blink check -validate` 纯校验模式、Docker Compose / K8s sidecar / HAProxy Lua 三套部署示例与 `examples/rule-packs/` 片段、延迟指标改为固定桶直方图
- `v0.6` — 官方多架构 GHCR 镜像（cosign 签名 + SBOM）与 Helm Chart（`oci://ghcr.io/tianjinhan/charts/blink-gate`）；`match.asn` 配合 `-geoip-asn`；`blink verifiers -update` 原子刷新范围表；`match.method` / `headers` / `query` / `css_load`；`import:` 内置规则包（`blink builtins`）与本地安全引用；`thresholds`/`weight` 打分与有界 `limits` 漏桶限流；免 JS 自动跳转的 `metarefresh` 挑战与可选 `-css-probe`；OpenResty Lua 连接器（`integrations/openresty/blink_gate.lua`）；Playwright 真浏览器 E2E（含禁 JS 跳转与方法条件用例）
- `v0.7` — WebAssembly 插件（ABI v1，wazero）：顶层 `plugins:` 声明与规则 `plugin:` 匹配，支持按插件 `config`、`timeout_ms` 和 `on_error`，附 C / Rust / TinyGo SDK 与示例（`sdks/`、`examples/plugins/`），CI 从源码重编验证；Grafana 面板（`integrations/grafana/blink-gate-overview.json`）与 Prometheus 告警规则（`integrations/prometheus/blink-gate-alerts.yml`）
- `v0.8` — 验证页改成三态卡片（计算中 / 通过 / 失败，配实时速率、重试按钮与有上限的退避重试）；`-challenge-brand-dir` 外部品牌包（`brand.yaml` + `override.css` + 三张插画），`SIGHUP` 原子热替换，资源 URL 带内容哈希；`blink brand init` / `blink brand preview`；`-challenge-lang` 与 `Accept-Language` q 值协商；`examples/brand/wink-sakura` 是第一套主题包
- `v0.9` —— 分级挑战（规则级 `challenge:` 与整数 `thresholds.tiers` 分数区间，配 HMAC 签名 `X-Blink-Challenge-Hint` 防篡改降级）；一键反代模式 `-proxy-upstream`（固定上游防 SSRF、透传 Cookie 与 WebSocket、`-deny-status 200|403` 仅作用于 deny、可选 `-preserve-referrer` 保留来源归因）；跑 PoW 前的 Cookie 禁用预检；`examples/proxy/` 无 nginx 示例与双 Compose 栈真浏览器 E2E
- `v0.10` —— 轻量蜜罐信号（挑战页 nonce CSS 隐藏诱饵链接、真实 200 页面零改动；零链接非递归静态诱饵页；`/24` 与 `/64` 前缀 TTL 有界声誉表；`match.honeypot` 与 pass cookie 双豁免；Grafana 面板与 `report`/指标）；`blink robots2policy` 精确转换 `*`/`$` 并支持 `-fragment`；`lists:` 本地 CIDR 名单 `SIGHUP` 原子热加载与 `match.ip_list`；`match.country` 配合 `-geoip-country`；策略 v1 schema 冻结（JSON Schema、`blink schema`、golden hash 兼容矩阵与 `docs/v1-compatibility.md`）；`blink check -doctor` 离线体检；迁移指南与 `examples/README.md` 选型总览；Helm `0.6.0`（新增 `lists:` 与 `extraArgs`）

## 开发

```bash
make build      # 生成 ./blink，并从 git tag 注入版本号
make test       # go test ./...
make check      # gofmt + go vet + staticcheck + go test -race ./...（CI 跑的就是它）
make lint       # gofmt + go vet + staticcheck（安装：go install honnef.co/go/tools/cmd/staticcheck@v0.8.2）
make vuln       # govulncheck ./...（需要联网，CI 在推 main 和每周一定时跑）
make bench      # 跑基准测试
```

代码有四条自我约束：配置写坏了宁可起不来、不放过；未知字段一律报错，让拼写错误无处可藏；只信连接、不信转发头；新部署先跑 shadow，读完日志再动手。

## 一起做

问题报告和策略思路都欢迎，见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全相关的问题请走 [SECURITY.md](SECURITY.md)，不要开公开 issue。

## 许可

MIT，见 [LICENSE](LICENSE)。
