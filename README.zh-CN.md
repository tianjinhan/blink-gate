# blink-gate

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

## 写一份策略

```yaml
version: 1
default: allow          # 没写规则的页面正常打开
mode: shadow            # 只判定、只记录，不拦

rules:
  - name: owner         # 这条必须放最前，否则下面的规则会先吃掉你自己的访问
    match: { ip: ["203.0.113.10"] }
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

完整版在 [`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf)，里面写了我踩了一下午的两个顺序问题：`try_files` 比 `auth_request` 先跑，所以判定要挂在最终吐内容的那个 location 上；兜底 location 的 `try_files` 末项不能写成 URI，否则服务一挂访客会被跳走。

## 不起服务也能判一次

```bash
$ blink check -policy policy.yaml -ip 20.171.1.2 -ua "GPTBot/1.1" -path /novel/1
verdict=deny rule=ai-training-crawlers mode=shadow
```

## 日志

一行一个 JSON，`jq`、`tail -f` 或报表脚本都能直接吃：

```json
{"ts":"2026-12-29T21:32:13+08:00","mode":"shadow","ip":"20.171.1.2","ua":"GPTBot/1.2","path":"/writing/x","verdict":"deny","rule":"ai-training-crawlers","note":"训练型爬虫","latency_us":150}
```

跑一周 shadow 后，两个问题基本就能决定要不要转 enforce：

```bash
# 本来会被拒的都是谁
grep '"verdict":"deny"' decisions.jsonl | grep -o '"ip":"[^"]*"' | sort | uniq -c | sort -rn | head

# 本来会被要求验证的是哪些页面
grep '"verdict":"challenge"' decisions.jsonl | grep -o '"path":"[^"]*"' | sort | uniq -c | sort -rn | head
```

## 限制

- v0.1 只负责判定，不提供验证页。401 交给已经在跑的那个验证入口；内置的工作量证明是 v0.2 的活。
- 还没有 ASN 和 GeoIP 匹配。`asn` 能被解析、校验，但标为未生效，今天写的策略以后会自动开始起作用。
- 没有 cookie、也不记录访客状态，所以验证结果还不能被记住。
- 图片和静态资源默认不经过判定：一个页面几十个资源，逐个判都要多一次子请求。护页面，不护像素。
- 判定依据是请求自己声称的身份：一个自称浏览器 UA 的爬虫会被当成浏览器。

## 路线

- `v0.1` — 策略引擎、`/check`、JSONL 决策日志、shadow 模式（当前）
- `v0.2` — 内置工作量证明、签名 cookie、`blink stats`
- `v0.3` — ASN 匹配、`blink doctor`、nginx 配置生成器
- `wink-sakura` — 验证页的可换肤主题包：几个 CSS 变量加三张图，套在已有验证页上，而不是替换它

## 开发

```bash
make build      # ./blink
make test       # go test ./...
make vet        # go vet ./...
make fmt        # gofmt -l -w .
```

代码有三条自我约束：配置写坏了宁可起不来、不放过；未知字段一律报错，让拼写错误无处可藏；新部署先跑 shadow，读完日志再动手。

## 一起做

问题报告和策略思路都欢迎，见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全相关的问题请走 [SECURITY.md](SECURITY.md)，不要开公开 issue。

## 许可

MIT，见 [LICENSE](LICENSE)。
