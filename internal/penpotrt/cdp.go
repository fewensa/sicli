package penpotrt

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type devTools struct {
	conn  *websocket.Conn
	base  *url.URL
	token string
	id    int
}

type cdpMessage struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

type pausedRequest struct {
	RequestID string `json:"requestId"`
	Request   struct {
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	} `json:"request"`
}

type cdpHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type continueRequest struct {
	RequestID string      `json:"requestId"`
	Headers   []cdpHeader `json:"headers,omitempty"`
}

func (p pausedRequest) continuation(base *url.URL, token string) continueRequest {
	continuation := continueRequest{RequestID: p.RequestID}
	if !browserAuthURL(base, p.Request.URL) {
		return continuation
	}
	for name, value := range p.Request.Headers {
		if !strings.EqualFold(name, "Authorization") {
			continuation.Headers = append(continuation.Headers, cdpHeader{name, value})
		}
	}
	sort.Slice(continuation.Headers, func(i, j int) bool {
		return continuation.Headers[i].Name < continuation.Headers[j].Name
	})
	continuation.Headers = append(continuation.Headers, cdpHeader{"Authorization", "Token " + token})
	return continuation
}

func browserAuthURL(base *url.URL, target string) bool {
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.Scheme != base.Scheme ||
		!strings.EqualFold(u.Hostname(), base.Hostname()) || effectivePort(u) != effectivePort(base) {
		return false
	}
	basePath := base.EscapedPath()
	requestPath := u.EscapedPath()
	if !strings.HasPrefix(requestPath, basePath+"/api/") && !strings.HasPrefix(requestPath, basePath+"/assets/") {
		return false
	}
	// Reject ambiguous paths that could resolve outside the allowed prefixes.
	return !strings.Contains(u.Path, "\\") && strings.TrimSuffix(u.Path, "/") == path.Clean(u.Path)
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func effectivePort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		return defaultPort(u.Scheme)
	}
	if value, err := strconv.ParseUint(port, 10, 16); err == nil {
		return strconv.FormatUint(value, 10)
	}
	return port
}

func browserFetchPattern(base *url.URL) string {
	pattern := *base
	host, port := strings.ToLower(base.Hostname()), effectivePort(base)
	switch {
	case port != defaultPort(base.Scheme):
		pattern.Host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		pattern.Host = "[" + host + "]"
	default:
		pattern.Host = host
	}
	return pattern.String() + "/*"
}

func openDevTools(ctx context.Context, endpoint, base, token string, client *http.Client) (*devTools, error) {
	origin, err := url.Parse(base)
	if err != nil || origin.Hostname() == "" {
		return nil, fmt.Errorf("invalid Penpot DevTools origin")
	}
	conn, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return nil, fmt.Errorf("could not connect to Chromium DevTools")
	}
	conn.SetReadLimit(8 << 20)
	return &devTools{conn: conn, base: origin, token: token}, nil
}

func (d *devTools) send(ctx context.Context, command string, params any) (int, error) {
	d.id++
	request := struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params any    `json:"params"`
	}{d.id, command, params}
	if err := wsjson.Write(ctx, d.conn, request); err != nil {
		return 0, fmt.Errorf("Chromium DevTools %s failed", command)
	}
	return d.id, nil
}

func (d *devTools) receive(ctx context.Context) (cdpMessage, error) {
	var message cdpMessage
	if err := wsjson.Read(ctx, d.conn, &message); err != nil {
		return cdpMessage{}, fmt.Errorf("Chromium DevTools connection closed")
	}
	if message.Method == "Fetch.requestPaused" {
		var event pausedRequest
		if err := json.Unmarshal(message.Params, &event); err != nil || event.RequestID == "" {
			return cdpMessage{}, fmt.Errorf("Chromium DevTools returned an invalid paused request")
		}
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := d.send(writeCtx, "Fetch.continueRequest", event.continuation(d.base, d.token)); err != nil {
			return cdpMessage{}, err
		}
	}
	return message, nil
}

func (d *devTools) call(ctx context.Context, command string, params, result any) error {
	id, err := d.send(ctx, command, params)
	if err != nil {
		return err
	}
	for {
		message, err := d.receive(ctx)
		if err != nil {
			return err
		}
		if message.ID == id {
			if message.Error != nil || (result != nil && json.Unmarshal(message.Result, result) != nil) {
				return fmt.Errorf("Chromium DevTools %s failed", command)
			}
			return nil
		}
	}
}

func (d *devTools) navigate(ctx context.Context, target string) error {
	if err := d.call(ctx, "Fetch.enable", map[string]any{
		"patterns": []map[string]string{{"urlPattern": browserFetchPattern(d.base)}},
	}, nil); err != nil {
		return err
	}
	var result struct {
		ErrorText string `json:"errorText"`
	}
	if err := d.call(ctx, "Page.navigate", map[string]string{"url": target}, &result); err != nil {
		return err
	}
	if result.ErrorText != "" {
		return fmt.Errorf("Chromium could not navigate to the Penpot workspace")
	}
	return nil
}

func (d *devTools) serve(ctx context.Context) error {
	for {
		if _, err := d.receive(ctx); err != nil {
			return err
		}
	}
}
