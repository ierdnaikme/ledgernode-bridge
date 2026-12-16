package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
)

// cmdStrangers sends --count requests without a valid token, each claiming another client address
// in X-Forwarded-For, and prints how many Bridge answered with each status. Through an ingress that
// replaces the header, they all count against one address and the stranger limit stops them; sent
// straight to Bridge, each counts against the address it claims.
func cmdStrangers(cfg config, args []string) error {
	fs := flag.NewFlagSet("strangers", flag.ContinueOnError)
	count := fs.Int("count", 40, "requests to send")
	if err := fs.Parse(args); err != nil {
		return err
	}
	statuses := map[string]int{}
	for i := range *count {
		c := cfg
		c.clientIP = fmt.Sprintf("203.0.113.%d", 1+i%250)
		status, _, _, err := doReq(c, http.MethodGet, "/v1/outbox", nil,
			map[string]string{"Authorization": "Bearer invalid-stranger-token-000000000000000000000"})
		if err != nil {
			return err
		}
		statuses[strconv.Itoa(status)]++
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"sent": *count, "statuses": statuses})
}
