package main

import blink "github.com/tianjinhan/blink-gate/sdks/tinygo"

func init() {
	blink.Handle(func(r *blink.Request) string {
		// config holds the expected X-Webhook-Token value for /webhook/ paths.
		if r.Config != "" && hasPrefix(r.Path, "/webhook/") {
			if r.Header("x-webhook-token") == r.Config {
				return blink.Allow
			}
			return blink.Challenge
		}
		return blink.Skip
	})
}

func main() {}

func hasPrefix(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return s[:len(prefix)] == prefix
}
