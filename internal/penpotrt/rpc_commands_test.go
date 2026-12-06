package penpotrt

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const rpcTestPAT = "test-pat+secret/encoded"
const rpcTestKey = "test-mcp+secret/encoded"
const rpcTestFile = ` { "id":"file", "name":"File", "project-id":"project", "revn":2, "vern":9,
  "data":{"pages":["second","first"],"pages-index":{"first":{"name":"First","objects":{"do-not-display":4}},"second":{"name":"Second"}}} } `

func TestRPCCommands(t *testing.T) {
	dir := setupState(t)
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		command, body := readRPCRequest(t, r)
		checkPAT(t, r, rpcTestPAT)
		calls = append(calls, command)
		switch command {
		case "get-teams":
			checkBody(t, body, map[string]any{})
			fmt.Fprint(w, `[{"id":"other","name":"Other","isDefault":false,"permissions":{"hidden":true}},
				{"id":"team","name":"My Team","is-default":true}]`)
		case "get-projects":
			switch body["team-id"] {
			case "other":
				checkBody(t, body, map[string]any{"team-id": "other"})
				fmt.Fprint(w, `[]`)
			case "team":
				checkBody(t, body, map[string]any{"team-id": "team"})
				fmt.Fprint(w, `[{"id":"project","teamId":"team","name":"Project"}]`)
			default:
				t.Error("unexpected team for get-projects")
				http.NotFound(w, r)
			}
		case "create-project":
			checkBody(t, body, map[string]any{"team-id": "team", "name": "New Project"})
			fmt.Fprint(w, `{"id":"project","name":"New Project"}`)
		case "rename-project":
			checkBody(t, body, map[string]any{"id": "project", "name": "Renamed"})
			fmt.Fprint(w, "null")
		case "delete-project":
			checkBody(t, body, map[string]any{"id": "project"})
			w.WriteHeader(http.StatusNoContent)
		case "get-project-files":
			checkBody(t, body, map[string]any{"project-id": "project"})
			fmt.Fprint(w, `[{"id":"file","name":"File"}]`)
		case "get-file":
			checkBody(t, body, map[string]any{"id": "file"})
			fmt.Fprint(w, rpcTestFile)
		case "create-file":
			checkBody(t, body, map[string]any{"project-id": "project", "name": "File"})
			fmt.Fprint(w, rpcTestFile)
		case "rename-file":
			checkBody(t, body, map[string]any{"id": "file", "name": "Renamed"})
			fmt.Fprint(w, "null")
		case "delete-file":
			checkBody(t, body, map[string]any{"id": "file"})
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected RPC command %q", command)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	writeTestConfig(t, dir, config{BaseURL: server.URL, AccessToken: rpcTestPAT, Token: rpcTestKey})
	workspaceURL := server.URL + "/#/workspace?team-id=team&project-id=project&file-id=file&page-id="
	for _, tc := range []struct {
		args  []string
		calls []string
		want  string
	}{
		{[]string{"team", "list", "--json"}, []string{"get-teams"}, `[{"id":"other","name":"Other","isDefault":false},{"id":"team","name":"My Team","isDefault":true}]`},
		{[]string{"project", "list"}, []string{"get-teams", "get-projects"}, `[{"id":"project","teamId":"team","name":"Project"}]`},
		{[]string{"project", "list", "--team-id", "other", "--json"}, []string{"get-projects"}, `[]`},
		{[]string{"project", "create", "--name", "New Project", "--json"}, []string{"get-teams", "create-project"}, `{"id":"project","name":"New Project"}`},
		{[]string{"project", "create", "--name", "New Project", "--team-id", "team"}, []string{"create-project"}, `{"id":"project","name":"New Project"}`},
		{[]string{"project", "rename", "--id", "project", "--name", "Renamed", "--json"}, []string{"rename-project"}, "null"},
		{[]string{"project", "delete", "--id", "project", "--json"}, []string{"delete-project"}, "null"},
		{[]string{"file", "list", "--project-id", "project", "--json"}, []string{"get-project-files"}, `[{"id":"file","name":"File"}]`},
		{[]string{"file", "get", "--id", "file"}, []string{"get-file"}, `{"id":"file","name":"File","projectId":"project","revn":2,"vern":9,"pages":[{"id":"second","name":"Second"},{"id":"first","name":"First"}]}`},
		{[]string{"file", "get", "--id", "file", "--summary", "--json"}, []string{"get-file"}, `{"id":"file","name":"File","projectId":"project","revn":2,"vern":9,"pages":[{"id":"second","name":"Second"},{"id":"first","name":"First"}]}`},
		{[]string{"file", "get", "--id", "file", "--raw", "--json"}, []string{"get-file"}, rpcTestFile},
		{[]string{"file", "create", "--project-id", "project", "--name", "File", "--json"}, []string{"get-teams", "get-projects", "get-projects", "create-file"}, fmt.Sprintf(`{"id":"file","name":"File","projectId":"project","pageId":"second","workspace_url":%q}`, workspaceURL+"second")},
		{[]string{"file", "rename", "--id", "file", "--name", "Renamed", "--json"}, []string{"rename-file"}, "null"},
		{[]string{"file", "delete", "--id", "file", "--json"}, []string{"delete-file"}, "null"},
		{[]string{"file", "url", "--id", "file"}, []string{"get-file", "get-teams", "get-projects", "get-projects"}, workspaceURL + "second\n"},
		{[]string{"file", "url", "--id", "file", "--page-id", "first+page", "--json"}, []string{"get-file", "get-teams", "get-projects", "get-projects"}, fmt.Sprintf(`{"workspace_url":%q}`, workspaceURL+"first%2Bpage")},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			calls = nil
			out := runCLI(t, "", 0, tc.args...)
			if !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("called %v, want %v", calls, tc.calls)
			}
			if tc.want == rpcTestFile || strings.HasPrefix(tc.want, "http://") {
				if out != tc.want {
					t.Fatalf("output = %q, want %q", out, tc.want)
				}
				return
			}
			var want, got any
			if json.Unmarshal([]byte(tc.want), &want) != nil || json.Unmarshal([]byte(out), &got) != nil || !reflect.DeepEqual(want, got) {
				t.Fatalf("output = %s, want %s", out, tc.want)
			}
		})
	}
}

func TestDefaultOnlyTeamAndAmbiguity(t *testing.T) {
	for _, teams := range []string{`[{"id":"only","name":"Only"}]`, `[{"id":"first"},{"id":"second"}]`, `[]`} {
		t.Run(teams, func(t *testing.T) {
			dir := setupState(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				command, body := readRPCRequest(t, r)
				checkPAT(t, r, rpcTestPAT)
				switch command {
				case "get-teams":
					fmt.Fprint(w, teams)
				case "get-projects":
					checkBody(t, body, map[string]any{"team-id": "only"})
					fmt.Fprint(w, `[]`)
				default:
					t.Error("unexpected RPC")
				}
			}))
			defer server.Close()
			writeTestConfig(t, dir, config{BaseURL: server.URL, AccessToken: rpcTestPAT})
			if strings.Contains(teams, "only") {
				runCLI(t, "", 0, "project", "list")
			} else if out := runCLI(t, "", 1, "project", "list"); !strings.Contains(out, "specify --team-id") {
				t.Fatalf("missing default-team hint: %s", out)
			}
		})
	}
}

func TestLegacyKeyConfig(t *testing.T) {
	dir := setupState(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("base_url = 'http://127.0.0.1:1'\nmcp_token = 'legacy-test-key'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runCLI(t, "", 0, "auth", "status", "--json")
	if !strings.Contains(out, `"mcp_ready": true`) || !strings.Contains(out, `"rpc_ready": false`) {
		t.Fatalf("unexpected legacy status: %s", out)
	}
	for _, args := range [][]string{{"team", "list"}, {"project", "list"}, {"file", "get", "--id", "file"}, {"bridge", "start", "--file-id", "file"}} {
		if out := runCLI(t, "", 1, args...); strings.TrimSpace(out) != rpcLoginHint {
			t.Fatalf("missing PAT diagnostic for %v: %s", args, out)
		}
	}
}

func TestRPCRedactsBothCredentials(t *testing.T) {
	dir := setupState(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkPAT(t, r, rpcTestPAT)
		query := url.QueryEscape(rpcTestKey)
		fmt.Fprintf(w, ` {"authorization":"Token %s","url":"https://design.example.test/mcp/stream?userToken=%s",
			"encoded_pat":"test-pat%%2bsecret%%2fencoded",
			"alternate_pat":"Token \u0074est-pat+secret\/encoded","alternate_key":"\u0074%s","plain":"\u0061"} `,
			rpcTestPAT, query, query[1:])
	}))
	defer server.Close()
	writeTestConfig(t, dir, config{BaseURL: server.URL, AccessToken: rpcTestPAT, Token: rpcTestKey})
	out := runCLI(t, "", 0, "file", "get", "--id", "file", "--raw", "--json")
	if !json.Valid([]byte(out)) || strings.Count(out, "***") != 5 || strings.Contains(out, "secret") {
		t.Fatal("raw file output leaked an escaped credential or did not retain valid JSON")
	}
	if !strings.Contains(out, `"plain":"\u0061"`) {
		t.Fatal("raw output altered an unrelated string encoding")
	}
}
