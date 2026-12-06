//go:build linux || darwin

package penpotrt

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/fewensa/sicli/internal/authflow"
)

func TestLoginBaseURL(t *testing.T) {
	// Keep RPCs local even if a regression chooses the hosted default.
	previous := http.DefaultTransport
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			return nil, fmt.Errorf("test tried to contact a non-loopback server")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		http.DefaultTransport = previous
	})

	testLoginBaseURLs(t, func(t *testing.T, args []string, stdin string, terminal, scripted bool, path, flagURL string, c config) (string, error) {
		var output bytes.Buffer
		streams := authflow.IO{Stdin: strings.NewReader(stdin), Stdout: &output, Stderr: &output}
		streams.ReadSecret = func(prompt string) (string, error) {
			return authflow.PromptLine(streams, prompt)
		}
		err := login(t.Context(), args, path, flagURL, c, streams, terminal)
		return output.String(), err
	})
}

func TestPackagedLoginBaseURL(t *testing.T) {
	binary := os.Getenv("PENPOT_TEST_BINARY")
	if binary == "" {
		t.Skip("run just test-penpot to exercise packaged auth")
	}
	testLoginBaseURLs(t, func(t *testing.T, args []string, stdin string, terminal, scripted bool, _, flagURL string, _ config) (string, error) {
		argv := []string{"--context", "prompt-test", "auth", "login"}
		if flagURL != "" {
			argv = append(argv, "--base-url", flagURL)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, append(argv, args...)...)
		cmd.Env = append(os.Environ(), "HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1,localhost")
		cmd.Stdin = strings.NewReader(stdin)
		if terminal {
			master, slave, err := pty.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer master.Close()
			defer slave.Close()
			if scripted {
				stdin += "\x04" // EOF in canonical terminal mode.
			}
			if _, err := master.WriteString(stdin); err != nil {
				t.Fatal(err)
			}
			cmd.Stdin = slave
		}
		output, err := cmd.CombinedOutput()
		return string(output), err
	})
}

func testLoginBaseURLs(t *testing.T, run func(*testing.T, []string, string, bool, bool, string, string, config) (string, error)) {
	t.Helper()
	const email = "prompt@example.test"
	const password = "mock-prompt-password"
	const token = "mock-prompt-pat"
	const key = "mock-prompt-key"
	const other = "https://other.example.test"
	const hosted = "https://design.penpot.app"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		command, body := readRPCRequest(t, r)
		switch command {
		case "get-profile":
			checkPAT(t, r, token)
			fmt.Fprintf(w, "{\"email\":%q}", email)
		case "login-with-password":
			checkBody(t, body, map[string]any{"email": email, "password": password})
			http.SetCookie(w, &http.Cookie{Name: "auth-token", Value: "mock-prompt-session"})
			fmt.Fprint(w, "{}")
		case "create-access-token":
			fmt.Fprintf(w, "{\"id\":\"mock-id\",\"token\":%q}", token)
		case "get-access-tokens":
			fmt.Fprintf(w, "[{\"type\":\"mcp\",\"token\":%q}]", key)
		case "update-profile-props":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected login RPC %q", command)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	for _, mode := range []string{"token", "password", "key"} {
		t.Run(mode, func(t *testing.T) {
			type scenario struct {
				name, saved, flagURL, envURL, inputURL, displayedURL, wantURL string
				keyInput                                                      string
				pipe, scripted, invalid                                       bool
			}
			cases := []scenario{
				{name: "custom URL", inputURL: " " + server.URL + "/ ", displayedURL: hosted, wantURL: server.URL},
				{name: "saved URL", saved: server.URL, inputURL: " \t", displayedURL: server.URL, wantURL: server.URL},
				{name: "flag overrides environment", saved: other, flagURL: server.URL, envURL: other, wantURL: server.URL},
				{name: "environment overrides saved", saved: other, envURL: server.URL, wantURL: server.URL},
				{name: "scripted terminal", saved: server.URL, scripted: true, wantURL: server.URL},
				{name: "piped stdin", saved: server.URL, pipe: true, wantURL: server.URL},
				{name: "invalid URL", inputURL: "http://selfhosted.example.test", displayedURL: hosted, invalid: true},
			}
			if mode == "key" {
				cases = append(cases,
					scenario{name: "hosted default", displayedURL: hosted, wantURL: hosted},
					scenario{name: "full MCP URL overrides prompt", inputURL: server.URL, displayedURL: hosted,
						keyInput: other + "/penpot/mcp/stream?userToken=" + key, wantURL: other + "/penpot"},
				)
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					dir := filepath.Join(setupState(t), "contexts", "prompt-test")
					current := config{BaseURL: tc.saved}
					writeTestConfig(t, dir, current)
					path := filepath.Join(dir, "config.toml")
					t.Setenv("PENPOT_BASE_URL", tc.envURL)

					args := []string{"--mode", mode}
					var stdin, wantPrompts string
					if tc.displayedURL != "" {
						stdin = tc.inputURL + "\n"
						wantPrompts = "Penpot Base URL [" + tc.displayedURL + "]: "
					}
					credential, credentialPrompt := key, "Penpot MCP key or URL: "
					switch mode {
					case "key":
						if tc.keyInput != "" {
							credential = tc.keyInput
						}
					case "token":
						credential, credentialPrompt = token, "Penpot Personal Access Token: "
					case "password":
						credential, credentialPrompt = password, "Penpot password: "
						if tc.scripted || tc.pipe {
							args = append(args, "--email", email, "--password-stdin")
						} else if !tc.invalid {
							stdin += email + "\n"
							wantPrompts += "Penpot email: "
						}
					}
					if tc.scripted && mode != "password" {
						args = append(args, "--non-interactive")
					}
					if !tc.invalid {
						stdin += credential + "\n"
						if !tc.scripted && !tc.pipe {
							wantPrompts += credentialPrompt
						}
					}

					out, err := run(t, args, stdin, !tc.pipe, tc.scripted, path, tc.flagURL, current)
					got, readErr := loadConfig(path)
					if tc.invalid {
						if err == nil || !strings.HasPrefix(out, wantPrompts) || strings.Contains(out, credentialPrompt) ||
							strings.Contains(out, "Penpot email: ") || readErr != nil || got != current {
							t.Fatalf("invalid URL should stop before credentials and preserve config, got %q (%v)", out, err)
						}
						return
					}
					if err != nil {
						t.Fatalf("login failed: %v\n%s", err, out)
					}
					// Real hidden prompts print a newline after reading the secret.
					if got := strings.ReplaceAll(out, ": \n", ": "); got != wantPrompts+"status: authenticated\n" {
						t.Fatalf("unexpected prompts or order: %q, want prefix %q", out, wantPrompts)
					}
					if readErr != nil || got.BaseURL != tc.wantURL || got.Token != key {
						t.Fatalf("wrong URL or key saved, URL = %q, want %q (%v)", got.BaseURL, tc.wantURL, readErr)
					}
					if mode != "key" && (got.AccessToken != token || got.Email != email) {
						t.Fatal("login did not save RPC credentials from the selected instance")
					}
				})
			}
		})
	}
}
