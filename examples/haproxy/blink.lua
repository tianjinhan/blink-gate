-- blink.lua: HAProxy integration for blink-gate /check.
--
-- Uses only HAProxy's built-in Lua API (core.httpclient, available in HAProxy 2.1+
-- with Lua support). No luarocks / haproxy-lua-http package is needed.
--
-- Load in `global` with:  lua-load /etc/haproxy/blink.lua
-- Invoke in HTTP rules with:  http-request lua.blink_check
--
-- Tunables via environment variables (read once at startup):
--   BLINK_HOST          IP address of blink-gate (default: 127.0.0.1)
--   BLINK_PORT          port of blink-gate (default: 9100)
--   BLINK_TIMEOUT_MS    max response wait in milliseconds (default: 300)

local blink_host = os.getenv("BLINK_HOST") or "127.0.0.1"
local blink_port = os.getenv("BLINK_PORT") or "9100"
local blink_timeout = tonumber(os.getenv("BLINK_TIMEOUT_MS")) or 300

local check_url = "http://" .. blink_host .. ":" .. blink_port .. "/check"
local check_dst = blink_host .. ":" .. blink_port

local function first_header(hdrs, name)
  local v = hdrs[name]
  if type(v) == "table" then
    return v[0] or v[1] or ""
  elseif type(v) == "string" then
    return v
  end
  return ""
end

-- Strip CR and LF so an untrusted header value can never inject extra headers
-- or a request line into the outbound HTTP request.
local function clean(val)
  return (tostring(val or ""):gsub("[\r\n]", " "))
end

local function blink_check(txn)
  local hdrs = txn.http:req_get_headers()

  -- txn.sf:* always returns a Lua string (avoids IP userdata tostring issues).
  local ip = txn.sf:src() or ""
  local uri = txn.sf:uri() or "/"
  local ua = first_header(hdrs, "user-agent")
  local cookie = first_header(hdrs, "cookie")
  local host = first_header(hdrs, "host")

  local proto = first_header(hdrs, "x-forwarded-proto")
  if proto == "" then
    local is_tls = txn.f:ssl_fc()
    if is_tls == true or is_tls == 1 then
      proto = "https"
    else
      proto = "http"
    end
  end

  local out_headers = {
    ["X-Real-IP"] = { clean(ip) },
    ["X-Original-UA"] = { clean(ua) },
    ["X-Original-URI"] = { clean(uri) },
    ["X-Original-Host"] = { clean(host) },
    ["X-Forwarded-Proto"] = { clean(proto) },
  }
  if cookie ~= "" then
    -- Forward the pass cookie so blink can verify `verified: [challenge]`.
    out_headers["Cookie"] = { clean(cookie) }
  end

  local ok, res = pcall(function()
    local client = core.httpclient()
    return client:get{
      url = check_url,
      dst = check_dst,
      headers = out_headers,
      timeout = blink_timeout,
    }
  end)

  if not ok or type(res) ~= "table" then
    -- status 0 signals a transport failure to HAProxy ACLs.
    txn:set_var("txn.blink_status", 0)
    return
  end

  local status = tonumber(res.status) or 0
  txn:set_var("txn.blink_status", status)

end

core.register_action("blink_check", { "http-req" }, blink_check, 0)
