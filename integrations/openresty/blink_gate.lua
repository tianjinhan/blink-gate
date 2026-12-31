-- blink-gate connector for OpenResty (ngx_lua).
--
-- Drop this file on lua_package_path and call from access_by_lua_block:
--
--   location / {
--       access_by_lua_block {
--           require("blink_gate").access({
--               location = "/_blink_check",
--               challenge_url = "/challenge",
--               on_error = "pass", -- or "deny"
--           })
--       }
--   }
--
-- The internal location `/_blink_check` must proxy_pass to blink-gate's
-- `/check` and forward X-Real-IP, X-Original-URI, X-Original-Method,
-- X-Original-Host and X-Original-UA. See examples/openresty/nginx.conf.

local ngx = ngx
local http_get = ngx.HTTP_GET

local M = {
    _VERSION = "0.6.0",
}

local function log_err(opts, ...)
    ngx.log(ngx.WARN, "[blink-gate] ", ...)
end

local function deny_or_pass_on_error(opts, reason, detail)
    if opts.on_error == "deny" then
        log_err(opts, "check failed (", reason, "): ", detail or "", "; denying request")
        return ngx.exit(opts.deny_status or 403)
    end
    log_err(opts, "check failed (", reason, "): ", detail or "", "; passing request (fail-open)")
    return nil -- fall through to the protected content
end

local function should_skip(opts, uri)
    local skip = opts.skip_uri_patterns
    if type(skip) ~= "table" then
        return false
    end
    for i = 1, #skip do
        if string.find(uri, skip[i]) then
            return true
        end
    end
    return false
end

function M.access(opts)
    opts = opts or {}
    local uri = ngx.var.request_uri or "/"

    if should_skip(opts, uri) then
        return nil
    end

    local capture_location = opts.location or "/_blink_check"
    -- Subrequest headers are configured on the internal location. Expose the
    -- original method and full URI (with query string) to nginx variables so
    -- the location can pass them as X-Original-Method / X-Original-URI.
    local orig_method = ngx.req.get_method()
    ngx.var.blink_original_method = orig_method
    ngx.var.blink_original_uri = uri

    local res, err = ngx.location.capture(capture_location, {
        method = http_get,
        body = nil,
        always_ignore_body = true,
        share_all_vars = false,
        -- Pass via capture vars: with share_all_vars=false subrequest
        -- variables are not inherited from ngx.var assignments above.
        vars = {
            blink_original_method = orig_method,
            blink_original_uri = uri,
        },
    })

    if not res then
        return deny_or_pass_on_error(opts, "no response", err)
    end

    if res.status == 200 then
        -- Stash the rule and (optional) score for access_log or diagnostics.
        local headers = res.headers or {}
        ngx.ctx.blink_rule = headers["x-blink-rule"] or headers["X-Blink-Rule"]
        ngx.ctx.blink_verdict = headers["x-blink-verdict"] or headers["X-Blink-Verdict"]
        return nil
    end

    if res.status == 401 then
        local challenge_base = opts.challenge_url or "/challenge"
        local next_uri = ngx.var.uri or "/"
        local sep = string.find(challenge_base, "?", 1, true) and "&" or "?"
        local target = challenge_base .. sep .. "next=" .. ngx.escape_uri(next_uri)

        if opts.redirect_on_challenge == false then
            ngx.status = 401
            ngx.header["Content-Type"] = "text/plain; charset=utf-8"
            ngx.header["Cache-Control"] = "no-store"
            ngx.say("Verification required. Open " .. target .. " in a browser.")
            return ngx.exit(401)
        end

        ngx.header["Cache-Control"] = "no-store"
        return ngx.redirect(target, 302)
    end

    if res.status == 403 then
        ngx.header["Cache-Control"] = "no-store"
        return ngx.exit(403)
    end

    return deny_or_pass_on_error(opts, "unexpected status", tostring(res.status))
end

return M
