package penpotrt

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type devTools struct {
	conn  *websocket.Conn
	base  string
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

func (p pausedRequest) continuation(base, token string) continueRequest {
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

func browserAuthURL(base, target string) bool {
	if !strings.HasPrefix(target, base+"/api/") && !strings.HasPrefix(target, base+"/assets/") {
		return false
	}
	u, err := url.Parse(target)
	if err != nil || u.User != nil || strings.Contains(u.Path, "\\") {
		return false
	}
	// Reject ambiguous paths that could resolve outside the allowed prefixes.
	return strings.TrimSuffix(u.Path, "/") == path.Clean(u.Path)
}

func openDevTools(ctx context.Context, endpoint, base, token string, client *http.Client) (*devTools, error) {
	conn, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return nil, fmt.Errorf("could not connect to Chromium DevTools")
	}
	conn.SetReadLimit(8 << 20)
	return &devTools{conn: conn, base: base, token: token}, nil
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
		"patterns": []map[string]string{{"urlPattern": d.base + "/*"}},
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
