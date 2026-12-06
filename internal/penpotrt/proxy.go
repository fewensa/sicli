package penpotrt

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

var requestHeaders = []string{
	"Content-Type", "Accept", "MCP-Protocol-Version", "Mcp-Session-Id",
	"Last-Event-ID", "Mcp-Method", "Mcp-Name",
}

var responseHeaders = []string{
	"Content-Type", "Cache-Control", "Mcp-Session-Id", "MCP-Protocol-Version", "Retry-After",
}

func startProxy(ctx context.Context, base, token string) (endpoint string, stop func(), err error) {
	target, err := url.Parse(base + streamPath + "?userToken=" + url.QueryEscape(token))
	if err != nil {
		return "", nil, fmt.Errorf("invalid Penpot MCP endpoint")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	path := "/" + rand.Text()
	discardLog := log.New(io.Discard, "", 0)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = target
			r.Out.Host = target.Host
			r.Out.Header = selectHeaders(r.In.Header, requestHeaders)
			r.Out.GetBody = nil
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header = selectHeaders(r.Header, responseHeaders)
			return nil
		},
		ErrorLog: discardLog,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Penpot MCP upstream request failed", http.StatusBadGateway)
		},
	}
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          discardLog,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != path || r.URL.RawQuery != "" {
				http.NotFound(w, r)
				return
			}
			switch r.Method {
			case http.MethodPost, http.MethodGet, http.MethodDelete:
				proxy.ServeHTTP(w, r)
			default:
				w.Header().Set("Allow", "POST, GET, DELETE")
				http.Error(w, "unsupported MCP HTTP method", http.StatusMethodNotAllowed)
			}
		}),
	}
	go func() { _ = server.Serve(listener) }()
	return "http://" + listener.Addr().String() + path, func() {
		cancel()
		_ = listener.Close()
		_ = server.Close()
	}, nil
}

func selectHeaders(source http.Header, names []string) http.Header {
	headers := make(http.Header)
	for _, name := range names {
		for _, value := range source.Values(name) {
			headers.Add(name, value)
		}
	}
	return headers
}
