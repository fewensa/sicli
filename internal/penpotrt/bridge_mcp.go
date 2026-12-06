package penpotrt

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const mcpProtocol = "2025-03-26"
const workspaceProbe = "return { fileId: penpot.currentFile?.id, pageId: penpot.currentPage?.id };"

type mcpProbe struct {
	client   *http.Client
	endpoint string
	protocol string
	session  string
	id       int
}

func waitWorkspace(ctx context.Context, launch bridgeLaunch) (canvasIDs, error) {
	probe := mcpProbe{
		client:   &http.Client{CheckRedirect: rejectRedirect},
		endpoint: launch.BaseURL + streamPath + "?userToken=" + url.QueryEscape(launch.MCPToken),
	}
	defer probe.client.CloseIdleConnections()
	defer probe.close()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		reported := probe.canvas(attempt, launch.Target, launch.RequirePage)
		cancel()
		if reported.FileID != "" {
			return reported, nil
		}
		select {
		case <-ctx.Done():
			return canvasIDs{}, fmt.Errorf("canvas did not report the requested target through Penpot MCP before the wait ended")
		case <-ticker.C:
		}
	}
}

func (p *mcpProbe) initialize(ctx context.Context) error {
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := p.call(ctx, "initialize", map[string]any{
		"protocolVersion": mcpProtocol,
		"capabilities":    struct{}{},
		"clientInfo":      map[string]string{"name": "sicli-penpot-bridge", "version": "1"},
	}, &result); err != nil {
		return err
	}
	if result.ProtocolVersion == "" {
		return fmt.Errorf("Penpot MCP returned no protocol version")
	}
	p.protocol = result.ProtocolVersion
	return p.call(ctx, "notifications/initialized", nil, nil)
}

type canvasIDs struct {
	FileID string `json:"fileId"`
	PageID string `json:"pageId"`
}

type canvasProbeResult struct {
	canvasIDs
	Result canvasIDs `json:"result"`
}

func (r canvasProbeResult) matches(target workspace, requirePage bool) canvasIDs {
	for _, ids := range []canvasIDs{r.Result, r.canvasIDs} {
		if ids.FileID == target.FileID && (!requirePage || ids.PageID == target.PageID) {
			return ids
		}
	}
	return canvasIDs{}
}

func (p *mcpProbe) canvas(ctx context.Context, target workspace, requirePage bool) canvasIDs {
	if p.protocol == "" {
		if err := p.initialize(ctx); err != nil {
			p.close()
			return canvasIDs{}
		}
	}
	var result struct {
		IsError           bool              `json:"isError"`
		StructuredContent canvasProbeResult `json:"structuredContent"`
		Content           []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := p.call(ctx, "tools/call", map[string]any{
		"name": "execute_code", "arguments": map[string]string{"code": workspaceProbe},
	}, &result); err != nil || result.IsError {
		return canvasIDs{}
	}
	if ids := result.StructuredContent.matches(target, requirePage); ids.FileID != "" {
		return ids
	}
	for _, entry := range result.Content {
		var reported canvasProbeResult
		if entry.Type == "text" && json.Unmarshal([]byte(entry.Text), &reported) == nil {
			if ids := reported.matches(target, requirePage); ids.FileID != "" {
				return ids
			}
		}
	}
	return canvasIDs{}
}

func (p *mcpProbe) request(ctx context.Context, method string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("could not build Penpot MCP request")
	}
	req.GetBody = nil
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if p.protocol != "" {
		req.Header.Set("MCP-Protocol-Version", p.protocol)
	}
	if p.session != "" {
		req.Header.Set("Mcp-Session-Id", p.session)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Penpot MCP request failed")
	}
	return resp, nil
}

func (p *mcpProbe) call(ctx context.Context, method string, params, result any) error {
	p.id++
	message := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id,omitempty"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JSONRPC: "2.0", Method: method, Params: params}
	if result != nil {
		message.ID = p.id
	}
	data, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("could not encode Penpot MCP request")
	}
	resp, err := p.request(ctx, http.MethodPost, bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && p.session != "" {
		p.protocol, p.session = "", ""
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Penpot MCP returned HTTP %d", resp.StatusCode)
	}
	if method == "initialize" {
		p.session = resp.Header.Get("Mcp-Session-Id")
	}
	if result == nil {
		return nil
	}
	return readMCPResult(resp, message.ID, result)
}

type mcpResult struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

func readMCPResult(resp *http.Response, id int, result any) error {
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var response mcpResult
	body := io.LimitReader(resp.Body, 1<<20)
	if media == "text/event-stream" {
		response = readMCPEvent(body, id)
	} else if err := json.NewDecoder(body).Decode(&response); err != nil {
		return fmt.Errorf("Penpot MCP returned invalid JSON")
	}
	if response.ID != id || response.Error != nil || json.Unmarshal(response.Result, result) != nil {
		return fmt.Errorf("Penpot MCP did not return a tool result")
	}
	return nil
}

func readMCPEvent(body io.Reader, id int) mcpResult {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var data strings.Builder
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" && data.Len() != 0 {
			var event mcpResult
			if json.Unmarshal([]byte(data.String()), &event) == nil && event.ID == id {
				return event
			}
			data.Reset()
		}
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			data.WriteString(strings.TrimPrefix(value, " "))
			data.WriteByte('\n')
		}
	}
	return mcpResult{}
}

func (p *mcpProbe) close() {
	if p.session == "" {
		p.protocol = ""
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if resp, err := p.request(ctx, http.MethodDelete, nil); err == nil {
		_ = resp.Body.Close()
	}
	p.protocol, p.session = "", ""
}
