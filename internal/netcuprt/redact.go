package netcuprt

import (
	"strings"
)

func redactSecrets(text string, secrets ...string) string {
	out := text
	for _, secret := range secrets {
		s := strings.TrimSpace(secret)
		if len(s) < 6 {
			continue
		}
		out = strings.ReplaceAll(out, s, "[REDACTED]")
	}
	return out
}
