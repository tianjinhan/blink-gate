use blink_gate_sdk::{blink_plugin, verdict, Request};

fn decide(req: &Request) -> &'static str {
    let ua = req.ua.to_ascii_lowercase();
    // Direct verdict: deny obvious headless automation claiming to be Chrome.
    if (ua.contains("chrome/") || ua.contains("safari/"))
        && (ua.contains("headlesschrome") || ua.contains("phantomjs"))
    {
        return verdict::DENY;
    }
    // config: "strict" opts into requiring Accept-Language on browser UAs.
    if req.config == "strict"
        && (ua.contains("mozilla/") || ua.contains("chrome/"))
        && !ua.contains("bot")
        && req.header("accept-language").map(|v| v.is_empty()).unwrap_or(true)
    {
        return verdict::CHALLENGE;
    }
    verdict::SKIP
}

blink_plugin!(decide);
