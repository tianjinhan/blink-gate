<img src="assets/brand/readme-header.zh.png" alt="blink-gate：放进来、去验证、拒掉，每个请求判一次">

站在站点前面，按一份策略给每个请求下一个结论：放进来、先去验证、直接拒掉——结论在请求到达站点之前就已经定了。

[English](README.md)

## 为什么做这个

个人站点上放着正经写的东西，会招来两种机器流量：搜索引擎把读者带过来，训练爬虫把内容搬走。整站立一堵墙，两种都挡住了。这个项目是为了让前一种照常进来，后一种进不来。

它原本是我自己站点的门卫，2026-12-29 起在 `shadow` 模式跑着。线上那份配置不属于这个仓库，这里只有通用部分。

## 一个请求怎么被判定

nginx 通过 `auth_request` 把每个页面请求发给 `GET /check`，带上访客地址、UA 和路径。blink-gate 从上往下扫策略，命中第一条规则就返回结论。

```
访客 → nginx → /check → 200 放行 | 401 去验证 | 403 拒绝
```

单个静态二进制，没有运行时依赖，也没有数据库。在 1.6G 内存的小机器上常驻约 5MB，一次判定 5–200 微秒（中位 13 微秒）。

`shadow` 模式下三种结论都返回 200，什么都不拦，真实判定放在响应头和日志里。新部署都从这个模式开始。

## 安装

需要 Go 1.22 或更新：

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

`blink serve` 有四个值得记住的参数：`-policy`、`-listen`（默认只听回环）、`-log`、`-trusted-proxies`（默认信任回环；写 `none` 表示一个转发头都不信）。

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

规则从上往下匹配，命中即停，顺序就是优先级。一条规则里的不同字段是「且」，同一字段里的多个值是「或」。完整起点见 [`examples/policy.min.yaml`](examples/policy.min.yaml)，字段逐个解释见 [`docs/policy-schema.md`](docs/policy-schema.md)。

字段名写错会直接启动失败，不是警告：`defualt` 拼错时宁可服务起不来，也不要这条规则悄悄没生效。

## 核验身份

UA 是「声称」，任何人都能填任何值。`verified` 拿去核对的是服务方自己公布的那份网段文件，于是白名单不再只是建议：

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
snapshot   2026-12-29
providers  7

provider        ranges
bingbot         29
chatgpt-user    364
google-special  272
google-user     1096
googlebot       317
gptbot          18
oai-searchbot   39
```

这张表是编译进二进制的快照——判定不等 DNS、不等 HTTP，机器不出网也能跑。`make verifiers` 会按服务方自己的地址重新拉一遍，每周还有一个工作流自动刷新并提交结果；某个服务方拉不到时那次刷新直接失败，而不是让它悄悄从表里消失。`-verifiers <file>` 可以换成你自己维护的表。

它能证明的范围很窄，值得说清：这条连接来自服务方声明的地址。它不证明意图；对不公布机器可读网段的服务方（今天有 DuckDuckGo、百度、Yandex），在反向 DNS 补上之前它们仍然只是名字匹配。

## 接进 nginx

```nginx
location = /_blink {
    internal;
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
    error_page 401 = @blink_challenge;
    error_page 403 = @blink_denied;
    error_page 500 502 503 504 = @blink_down;   # 判定服务挂了，站点照常开
    proxy_pass http://127.0.0.1:8081;
}

location @blink_down { proxy_pass http://127.0.0.1:8081; }   # 与上面同体，只是不带 auth_request
```

完整版在 [`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf)，里面写了三个接线上的坑：`try_files` 比 `auth_request` 先跑，所以判定要挂在最终吐内容的那个 location 上；兜底 location 的 `try_files` 末项不能写成 URI，否则服务一挂访客会被跳走；前面套了 CDN 时，必须先用 `real_ip` 把 `$remote_addr` 还原成访客，否则每一条判定都是对 CDN 的判定。

**转发头只从可信来源采信。** `-trusted-proxies` 默认只有回环，刚好覆盖「nginx 和 gate 在同一台机器」这种常规部署；其他来源一律按它自己连上来的地址判，发一个 `X-Real-IP: <你白名单里的地址>` 也换不到放行。同理，为了让 Cloudflare 能用而把 `-trusted-proxies` 放宽到 `0.0.0.0/0` 是不行的——那等于把白名单交给任何人，正确做法是在 nginx 里先还原真实 IP。

## 不起服务也能判一次

```bash
$ blink check -policy policy.yaml -ip 20.171.1.2 -ua "GPTBot/1.1" -path /novel/1
verdict=deny rule=ai-training-crawlers mode=shadow
```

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

`blink report -` 从标准输入读，日志可以直接 ssh 管道过来。最该看的是末尾的 checks：那几条都不是攻击，而是「看起来在正常工作」的配置错误——某条 deny 规则顺手把 `robots.txt` 也拒了、反向代理其实没在链路里、所有抓取都来自一个空 UA。

## 慢慢开闸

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

`/metrics` 是 Prometheus 文本，和数据面 `/check` 同一个监听端口。在 nginx 里把这个 location 设成 internal，或者只从本机抓：它报的正是门对每个人做了什么，对被判定的一方来说是侦察材料。

开闸前还有最后一件事：确认那个验证入口是真的。401 落到 404 上，就是一道带洞的墙。

## 限制

- 这一层只负责判定，不提供验证页。401 交给已经在跑的那个验证入口，blink-gate 自己不出验证页。
- 还没有 ASN 和 GeoIP 匹配。`asn` 能被解析、校验，但标为未生效，今天写的策略以后会自动开始起作用。
- 没有 cookie、也不记录访客状态，所以验证结果还不能被记住。
- 图片和静态资源默认不经过判定：一个页面几十个资源，逐个判都要多一次子请求。护页面，不护像素。
- 大部分判定依据仍是请求自己声称的身份，例外有两处：连接上来的地址对 `-trusted-proxies` 校验，`verified` 拿服务方公布的网段校验声称本身。自称浏览器 UA 的爬虫还是会被当成浏览器；目前只有网段表里那七家能按网络核验，反向 DNS（针对不公布网段的那几家）是下一步。

## 路线

- `v0.1` — 策略引擎、`/check`、JSONL 决策日志、shadow 模式
- `v0.1.1` — 转发头的可信边界、日志背压、每条记录带策略哈希、默认规则保证 `robots.txt` 可达
- `v0.2` — `blink report`、`enforce_ratio` 灰度、SIGHUP 热重载、`/metrics`、策略包、Caddy `forward_auth`、按官方网段核验的 `verified`（当前）
- `v0.3` — 给不公布网段的服务方补反向 DNS、Traefik 与 Envoy 配置、一份参考验证页
- `wink-sakura` — 验证页的可换肤主题包：几个 CSS 变量加三张图，套在已有验证页上，而不是替换它

## 开发

```bash
make build      # ./blink
make test       # go test ./...
make vet        # go vet ./...
make fmt        # gofmt -l -w .
```

代码有四条自我约束：配置写坏了宁可起不来、不放过；未知字段一律报错，让拼写错误无处可藏；只信连接、不信转发头；新部署先跑 shadow，读完日志再动手。

## 一起做

问题报告和策略思路都欢迎，见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全相关的问题请走 [SECURITY.md](SECURITY.md)，不要开公开 issue。

## 许可

MIT，见 [LICENSE](LICENSE)。
