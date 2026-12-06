package penpotrt

import (
	"encoding/json"
	"io"
	"net/url"
	"sort"
	"strings"
)

type redactingWriter struct {
	writer io.Writer
	redact func(string) string
}

func (w redactingWriter) Write(data []byte) (int, error) {
	if _, err := io.WriteString(w.writer, w.redact(string(data))); err != nil {
		return 0, err
	}
	return len(data), nil
}

func tokenRedactor(tokens ...string) func(string) string {
	sort.Slice(tokens, func(i, j int) bool { return len(tokens[i]) > len(tokens[j]) })
	var masks []func(string) string
	for _, token := range tokens {
		if token != "" {
			masks = append(masks, redactToken(token))
		}
	}
	return func(text string) string {
		for _, mask := range masks {
			text = mask(text)
		}
		return text
	}
}

func redactToken(token string) func(string) string {
	escaped, _ := json.Marshal(token)
	literal := strings.NewReplacer(token, "***", string(escaped[1:len(escaped)-1]), "***")
	return func(text string) string {
		plusAsSpace := strings.Contains(token, " ")
		if !strings.Contains(text, "%") && !(plusAsSpace && strings.Contains(text, "+")) {
			return literal.Replace(text)
		}
		var out strings.Builder
		last := 0
		for i := 0; i < len(text); {
			c := text[i]
			if c != '%' && c != token[0] && !(c == '+' && plusAsSpace) {
				i++
				continue
			}
			n := encodedTokenLength(text[i:], token)
			if n == 0 {
				i++
				continue
			}
			out.WriteString(literal.Replace(text[last:i]))
			out.WriteString("***")
			i += n
			last = i
		}
		out.WriteString(literal.Replace(text[last:]))
		return out.String()
	}
}

// encodedTokenLength compares the token with a URL-encoded string prefix
// without decoding or changing the rest of the output.
func encodedTokenLength(text, token string) int {
	if strings.HasPrefix(text, token) {
		return len(token)
	}
	offset := 0
	for i := 0; i < len(token); i++ {
		if offset >= len(text) {
			return 0
		}
		c := text[offset]
		offset++
		switch {
		case c == '%' && offset+2 <= len(text):
			decoded, err := url.PathUnescape(text[offset-1 : offset+2])
			if err == nil {
				c = decoded[0]
				offset += 2
			}
		case c == '+' && token[i] == ' ':
			c = ' '
		}
		if c != token[i] {
			return 0
		}
	}
	return offset
}
