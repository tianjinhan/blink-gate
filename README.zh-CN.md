<img src="assets/brand/readme-header.png?v=2" alt="blink-gate — allow · challenge · refuse, once per request">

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

规则从上往下匹配，命中即停，顺序就是优先级。一条规则里的不同字段是「且」，同一字段里的多个值是「或」。完整起点见 [`examples/policy.min.yaml`](examples/policy.min.yaml)，字段逐个解释见 [`docs/policy-schema.md`](docs/policy-schema.md)。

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
snapshot   2026-12-29
providers  9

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
Refresh the snapshot with `make verifiers`. 每周一次的 workflow 会跑同一套抓取，有变化就报出来，但不替你提交：快照跟着发布走，让一个 bot 把提交推上去，仓库的贡献者列表里就永远留着它。
```

这张表是编译进二进制的快照——判定不等 DNS、不等 HTTP，机器不出网也能跑。`make verifiers` 会按服务方自己的地址重新拉一遍，每周还有一个工作流自动刷新并提交结果；某个服务方拉不到时那次刷新直接失败，而不是让它悄悄从表里消失。`-verifiers <file>` 可以换成你自己维护的表。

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

开闸前还有最后一件事：确认那个验证入口是真的。401 落到 404 上，就是一道带洞的墙。示例页就是拿来当那个入口的，代价写在上面「一份把圈走完的验证页」那一节里。

## 限制

- 这一层只负责判定，自己不出验证页。401 交给已经在跑的那个入口；`examples/forward-auth/` 里那份是给人抄的示例，不是二进制会顺手起一个服务。
- 还没有 ASN 和 GeoIP 匹配。`asn` 能被解析、校验，但标为未生效，今天写的策略以后会自动开始起作用。
- 没有 cookie，也不记访客状态。「他验过了」这件事记在入口那一层：示例页的 cookie 是在 nginx 里查的，查在问 gate 之前，所以 gate 从头到尾不知道有这回事，也没法让它过期。
- 图片和静态资源默认不经过判定：一个页面几十个资源，逐个判都要多一次子请求。护页面，不护像素。
- 大部分判定依据仍是请求自己声称的身份，例外有两处：连接上来的地址对 `-trusted-proxies` 校验，`verified` 拿服务方公布的网段校验声称本身。自称浏览器 UA 的爬虫还是会被当成浏览器；目前支持网络核验的是网段表里的九家（含 `applebot` 和 `duckduckbot`），加上走反向 DNS 的 `baiduspider` 和 `yandexbot`。

## 路线

- `v0.1` — 策略引擎、`/check`、JSONL 决策日志、shadow 模式
- `v0.1.1` — 转发头的可信边界、日志背压、每条记录带策略哈希、默认规则保证 `robots.txt` 可达
- `v0.2` — `blink report`、`enforce_ratio` 灰度、SIGHUP 热重载、`/metrics`、策略包、Caddy `forward_auth`、按官方网段核验的 `verified`
- `v0.3` — 给不公布网段的服务方补反向 DNS、`-any-path` 与 Traefik / Envoy 配置、一份参考验证页（当前）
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
