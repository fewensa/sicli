package penpotrt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const rpcLoginHint = "RPC/bridge commands require a Personal Access Token; run 'penpot auth login' (password or --mode token) once to enable full access"

type rpcClient struct {
	http    *http.Client
	base    string
	token   string
	session *http.Cookie
}

func newRPCClient(base, token string) rpcClient {
	return rpcClient{
		http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: rejectRedirect},
		base: base, token: token,
	}
}

func rejectRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

type rpcStatusError struct {
	command string
	status  int
}

func (e rpcStatusError) Error() string {
	return fmt.Sprintf("Penpot %s returned HTTP %d", e.command, e.status)
}

func (c rpcClient) request(ctx context.Context, command string, payload any) (*http.Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("could not encode Penpot %s request", command)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/rpc/command/"+command, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("could not build Penpot %s request", command)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Token "+c.token)
	}
	if c.session != nil {
		req.AddCookie(c.session)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Penpot %s request failed", command)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, rpcStatusError{command, resp.StatusCode}
	}
	return resp, nil
}

func (c rpcClient) call(ctx context.Context, command string, payload, result any) error {
	resp, err := c.request(ctx, command, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := io.Reader(resp.Body)
	if command != "get-file" {
		body = io.LimitReader(body, 16<<20)
	}
	if result == nil {
		_, _ = io.Copy(io.Discard, body)
		return nil
	}
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(result); err == io.EOF && resp.StatusCode == http.StatusNoContent {
		if raw, ok := result.(*json.RawMessage); ok {
			*raw = json.RawMessage("null")
			return nil
		}
	} else if err == nil && decoder.Decode(new(json.RawMessage)) == io.EOF {
		return nil
	}
	return fmt.Errorf("Penpot %s returned invalid JSON", command)
}

func (c rpcClient) rawFile(ctx context.Context, id string) ([]byte, error) {
	resp, err := c.request(ctx, "get-file", map[string]string{"id": id})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || !json.Valid(data) {
		return nil, fmt.Errorf("Penpot get-file returned invalid JSON")
	}
	return data, nil
}
