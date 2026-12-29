package mcpoauth

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixture(t *testing.T, handler http.HandlerFunc, ttl time.Duration) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := &Client{Name: "openpencil", Endpoint: server.URL + "/mcp", StateDir: t.TempDir()}
	err := client.Save(Token{Endpoint: client.Endpoint, Resource: server.URL + "/audience", TokenEndpoint: server.URL + "/token", ClientID: "client", AccessToken: "initial-access", RefreshToken: "initial-refresh", ExpiresAt: time.Now().Add(ttl)})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestUnauthorizedReplayAndRotation(t *testing.T) {
	for _, rejectAgain := range []bool{false, true} {
		t.Run(fmt.Sprintf("rejectAgain=%v", rejectAgain), func(t *testing.T) {
			var calls, refreshes atomic.Int32
			client := fixture(t, func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/token" {
					refreshes.Add(1)
					if req.Method != "POST" || req.FormValue("client_id") != "client" || req.FormValue("grant_type") != "refresh_token" || req.FormValue("refresh_token") != "initial-refresh" || req.FormValue("resource") != "http://"+req.Host+"/audience" {
						t.Error("wrong refresh parameters")
					}
					fmt.Fprint(w, `{"access_token":"next-access","refresh_token":"next-refresh","expires_in":3600}`)
					return
				}
				body, err := io.ReadAll(req.Body)
				if err != nil || string(body) != "same body" || req.Header.Get("Mcp-Session-Id") != "session" {
					t.Error("lost request body or session")
				}
				first := calls.Add(1) == 1
				want := "Bearer next-access"
				if first {
					want = "Bearer initial-access"
				}
				if req.Header.Get("Authorization") != want {
					t.Error("incorrect bearer token")
				}
				if first || rejectAgain {
					w.WriteHeader(401)
				}
			}, time.Hour)
			httpClient := &http.Client{Transport: client}
			resp, err := httpClient.Post(client.Endpoint+"/other", "text/plain", nil)
			if err == nil {
				resp.Body.Close()
				t.Fatal("sent credentials outside endpoint")
			}
			req, err := http.NewRequestWithContext(t.Context(), "POST", client.Endpoint, strings.NewReader("same body"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Mcp-Session-Id", "session")
			resp, err = httpClient.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			if rejectAgain && (err == nil || !strings.Contains(err.Error(), "openpencil auth login")) || !rejectAgain && err != nil {
				t.Fatalf("unexpected result %v", err)
			}
			if calls.Load() != 2 || refreshes.Load() != 1 {
				t.Fatalf("calls %d, refreshes %d", calls.Load(), refreshes.Load())
			}
			token, err := client.Load()
			if err != nil || token.AccessToken != "next-access" || token.RefreshToken != "next-refresh" || time.Until(token.ExpiresAt) < time.Minute || token.Resource == "" {
				t.Fatal("rotation not persisted", err)
			}
			if got := client.Redact("initial-access next-access initial-refresh next-refresh"); got != "*** *** *** ***" {
				t.Fatal("rotated credentials not redacted")
			}
		})
	}
}

func TestConcurrentRefresh(t *testing.T) {
	if dir := os.Getenv("SICLI_TEST_REFRESH_DIR"); dir != "" {
		client := &Client{StateDir: dir, Endpoint: os.Getenv("SICLI_TEST_ENDPOINT")}
		token, err := client.access(t.Context(), "")
		if err != nil || token.AccessToken != "fresh" || token.RefreshToken != "initial-refresh" {
			t.Fatal("expected refreshed token with previous refresh token", err)
		}
		return
	}
	var requests atomic.Int32
	client := fixture(t, func(w http.ResponseWriter, req *http.Request) {
		if requests.Add(1) > 1 {
			t.Error("refresh token reused")
			w.WriteHeader(400)
			return
		}
		time.Sleep(100 * time.Millisecond)
		fmt.Fprint(w, `{"access_token":"fresh","expires_in":3600}`)
	}, 20*time.Second)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestConcurrentRefresh$")
			cmd.Env = append(os.Environ(), "SICLI_TEST_REFRESH_DIR="+client.StateDir, "SICLI_TEST_ENDPOINT="+client.Endpoint, "GOMAXPROCS=1")
			output, err := cmd.CombinedOutput()
			if err != nil {
				err = fmt.Errorf("child: %w: %s", err, output)
			}
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("got %d proactive refreshes", requests.Load())
	}
}

func TestLoginRequired(t *testing.T) {
	client := fixture(t, func(w http.ResponseWriter, req *http.Request) { http.Error(w, "sensitive", 400) }, -time.Hour)
	check := func() {
		t.Helper()
		_, err := client.access(t.Context(), "")
		if err == nil || !strings.Contains(err.Error(), "openpencil auth login") || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("missing actionable error", err)
		}
	}
	check()
	if err := client.Logout(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(client.StateDir, "apps", "openpencil", "instances", "openpencil")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestMetadataFallback(t *testing.T) {
	for _, invalid := range []string{"missing", "mismatch", "not-found"} {
		t.Run(invalid, func(t *testing.T) {
			var count atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				origin := "http://" + req.Host
				switch req.URL.Path {
				case "/.well-known/oauth-protected-resource/path/mcp":
					count.Add(1)
					switch invalid {
					case "missing":
						fmt.Fprintf(w, `{"authorization_servers":[%q]}`, origin+"/wrong")
					case "mismatch":
						fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, origin+"/other", origin+"/wrong")
					default:
						http.NotFound(w, req)
					}
				case "/.well-known/oauth-protected-resource":
					if count.Load() != 1 {
						t.Error("expected path first")
					}
					fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, origin, origin+"/issuer")
				case "/.well-known/oauth-authorization-server/issuer":
					fmt.Fprintf(w, `{"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q}`, origin+"/wrong", origin+"/wrong", origin+"/wrong")
				case "/.well-known/openid-configuration/issuer":
					fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q}`, origin+"/other", origin+"/wrong", origin+"/wrong", origin+"/wrong")
				case "/issuer/.well-known/openid-configuration":
					fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q}`, origin+"/issuer", origin+"/authorize", origin+"/token", origin+"/register")
				default:
					http.NotFound(w, req)
				}
			}))
			defer server.Close()
			meta, _, err := discoverOAuthMetadata(t.Context(), server.Client(), server.URL+"/path/mcp")
			if err != nil || meta.Resource != server.URL || meta.Issuer != server.URL+"/issuer" || meta.TokenEndpoint != server.URL+"/token" {
				t.Fatal("metadata discovery failed", err)
			}
		})
	}
}
