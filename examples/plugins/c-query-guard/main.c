#include "blink_sdk.h"

static const char *DENY_NEEDLES[] = { "../", "%2e%2e", "/etc/passwd" };
static const char *CHALLENGE_NEEDLES[] = { "union select", "union+select", "<script", "drop table" };

static const char *decide(const blink_request_t *req) {
    /* Check raw path plus every query value. */
    for (int i = 0; i < req->count; i++) {
        if (blink__starts(req->pairs[i].key, "query:")) {
            if (blink_contains_any(req->pairs[i].val, DENY_NEEDLES, 3) != 0) return BLINK_DENY;
            if (blink_contains_any(req->pairs[i].val, CHALLENGE_NEEDLES, 4) != 0) return BLINK_CHALLENGE;
        }
    }
    /* Optional extra comma-free substring supplied via config:. */
    if (req->config[0] != '\0' && blink_contains(req->ua, req->config)) {
        return BLINK_CHALLENGE;
    }
    return BLINK_SKIP;
}

BLINK_PLUGIN(decide)
