package aityprt

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fewensa/sicli/services/aityp"
	"github.com/pb33f/libopenapi"
)

func TestEmbeddedOpenAPI(t *testing.T) {
	doc, err := libopenapi.NewDocument([]byte(aityp.OpenAPI()))
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.GetVersion(); got != "3.1.0" {
		t.Fatalf("OpenAPI version = %q", got)
	}
	model, err := doc.BuildV3Model()
	if err != nil {
		t.Fatal(err)
	}
	paths := model.Model.Paths.PathItems
	if paths.Len() != 9 {
		t.Fatalf("OpenAPI path count = %d, want 9", paths.Len())
	}
	for pair := paths.First(); pair != nil; pair = pair.Next() {
		path, item := pair.Key(), pair.Value()
		operations := item.GetOperations()
		if operations.Len() != 1 || item.Get == nil {
			t.Fatalf("%s must define exactly one GET operation", path)
		}
		response, ok := item.Get.Responses.Codes.Get("200")
		if !ok {
			t.Fatalf("%s is missing HTTP 200", path)
		}
		media, ok := response.Content.Get("application/json")
		if !ok || media.Schema == nil {
			t.Fatalf("%s is missing its JSON response schema", path)
		}
		if _, err := media.Schema.BuildSchema(); err != nil {
			t.Fatalf("%s response schema: %v", path, err)
		}
	}
	image, ok := paths.Get(imagePath)
	if !ok {
		t.Fatal("OpenAPI is missing the image path")
	}
	wantEnums := map[string]string{
		"site":     "All,gcr.io,ghcr.io,quay.io,k8s.gcr.io,docker.io,registry.k8s.io,docker.elastic.co,skywalking.docker.scarf.sh,mcr.microsoft.com,docker.n8n.io",
		"platform": "All,linux/386,linux/amd64,linux/arm64,linux/arm,linux/ppc64le,linux/s390x,linux/mips64le,linux/riscv64,linux/loong64",
	}
	if len(image.Get.Parameters) != 3 {
		t.Fatalf("image parameters = %d, want 3", len(image.Get.Parameters))
	}
	for _, param := range image.Get.Parameters {
		if param.In != "query" {
			t.Errorf("%s is in %s, want query", param.Name, param.In)
		}
		required := param.Required != nil && *param.Required
		if required != (param.Name == "search") {
			t.Errorf("unexpected required setting for %s", param.Name)
		}
		if param.Name == "search" {
			continue
		}
		var choices []string
		for _, value := range param.Schema.Schema().Enum {
			choices = append(choices, value.Value)
		}
		if got, want := strings.Join(choices, ","), wantEnums[param.Name]; got != want || want == "" {
			t.Errorf("%s choices = %q, want %q", param.Name, got, want)
		}
	}
}

func TestGeneratedCommands(t *testing.T) {
	isolateTestEnvironment(t)
	const mirrored = `{"source":"docker.io/nginx:latest","mirror":"mirror.example/nginx:latest","platform":"linux/amd64","size":"50MB","createdAt":"2026-01-02T03:04:05Z"}`
	const mirrorList = `{"count":1,"error":false,"results":[` + mirrored + `]}`
	const emptyList = `{"count":0,"error":false,"results":[]}`
	const email = "test+tag/?#@example.com"
	const search = "gcr.io/google-containers/coredns:1.2"
	tests := []struct {
		name, path, body string
		args             []string
		query            url.Values
	}{
		{name: "latest", path: "latest", body: mirrorList},
		{name: "website", path: "website", body: `{"error":false,"mirror_site":[{"site":"docker.io","count":32729}],"supported_arch":["linux/amd64"],"supported_site":["docker.io"]}`},
		{name: "wait", path: "wait", body: emptyList},
		{name: "today", path: "today", body: mirrorList},
		{name: "error", path: "error", body: `{"count":1,"error":false,"results":[{"source":"docker.io/nginx:missing","platform":"linux/amd64","error":"Unknown tag","createdAt":"2026-01-02T03:04:05Z"}]}`},
		{name: "health", path: "health", body: `{"status":200}`},
		{name: "email", path: "email/" + url.PathEscape(email), body: emptyList, args: []string{email}},
		{name: "ip", path: "ip", body: `{"ClientIp":"192.0.2.1","RealIp":"198.51.100.1"}`},
		{
			name: "image", path: "image",
			body:  `{"aiprompt":"Check the tag","count":1,"error":false,"results":[` + mirrored + `]}`,
			args:  []string{"--search", search, "--site", "gcr.io", "--platform", "linux/amd64"},
			query: url.Values{"search": {search}, "site": {"gcr.io"}, "platform": {"linux/amd64"}},
		},
		{
			name: "image", path: "image",
			body:  `{"aiprompt":"","count":0,"error":false,"results":[]}`,
			args:  []string{"--search=nginx"},
			query: url.Values{"search": {"nginx"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.EscapedPath() != "/api/v1/"+tc.path {
					t.Errorf("request = %s %s, want GET /api/v1/%s", r.Method, r.URL.EscapedPath(), tc.path)
				}
				if got := r.URL.Query().Encode(); got != tc.query.Encode() {
					t.Errorf("query = %q, want %q", got, tc.query.Encode())
				}
				if r.Header.Get("Authorization") != "" {
					t.Error("public API request included authorization")
				}
				writeJSON(w, tc.body)
			}))
			defer server.Close()

			args := append([]string{tc.name, "--base-url=" + server.URL, "-o", "json"}, tc.args...)
			out, stderr, err := runAityp(args...)
			if err != nil {
				t.Fatalf("run %v: %v\n%s", args, err, stderr)
			}
			assertJSON(t, out, tc.body)
			if got := calls.Load(); got != 1 {
				t.Fatalf("requests = %d, want one API request", got)
			}
		})
	}
}

func TestHelpAndValidationMakeNoRequests(t *testing.T) {
	isolateTestEnvironment(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	defer server.Close()
	t.Setenv("AITYP_BASE_URL", server.URL)

	out, _, err := runAityp("--version")
	if err != nil || out != "aityp 0.6.0 (0123456789ab)\n" {
		t.Fatalf("--version = %q, err = %v", out, err)
	}
	out, _, err = runAityp("--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"latest", "website", "wait", "today", "error", "health", "email", "ip", "image", "--base-url", "--context", "context"} {
		if !strings.Contains(out, word) {
			t.Errorf("help missing %q:\n%s", word, out)
		}
	}
	out, _, err = runAityp("image", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--search", "--site", "--platform"} {
		if !strings.Contains(out, flag) {
			t.Errorf("image help missing %q:\n%s", flag, out)
		}
	}
	for _, args := range [][]string{{"image"}, {"image", "--search="}} {
		if _, _, err := runAityp(args...); err == nil || !strings.Contains(err.Error(), "search") {
			t.Fatalf("run %v without search: %v", args, err)
		}
	}
	if _, _, err := runAityp("email"); err == nil || !strings.Contains(err.Error(), "email") {
		t.Fatalf("missing email error = %v", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("local commands made %d HTTP requests", got)
	}
}

func TestRestishOutputAndIsolation(t *testing.T) {
	isolateTestEnvironment(t)
	config := filepath.Join(t.TempDir(), "restish.json")
	const badConfig = "deliberately invalid"
	if err := os.WriteFile(config, []byte(badConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RSH_CONFIG", config)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.EscapedPath(); got != "/prefix%3F%23%2F%2Fvalue/api/v1/latest" {
			t.Errorf("unexpected escaped path %s", got)
		}
		writeJSON(w, `{"count":1,"error":false,"results":[{"source":"docker.io/nginx:latest","platform":"linux/amd64"}]}`)
	}))
	defer server.Close()
	out, stderr, err := runAityp("--rsh-config", config, "--base-url", server.URL+"/prefix%3F%23%2F%2Fvalue/", "latest", "-f", "body.results", "-o", "table")
	if err != nil || !strings.Contains(out, "docker.io/nginx:latest") || !strings.Contains(out, "linux/amd64") {
		t.Fatalf("filtered table = %q, stderr = %q, err = %v", out, stderr, err)
	}
	data, err := os.ReadFile(config)
	if err != nil || string(data) != badConfig || os.Getenv("RSH_CONFIG") != config {
		t.Fatalf("Restish config changed: data = %q, err = %v", data, err)
	}
}

func TestHTTPSWithPrivateCA(t *testing.T) {
	isolateTestEnvironment(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/health" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		writeJSON(w, `{"status":200}`)
	}))
	defer server.Close()

	ca := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := runAityp("--base-url", server.URL, "health", "--rsh-ca-cert", ca, "-o", "json")
	if err != nil {
		t.Fatalf("private CA request failed: %v\n%s", err, stderr)
	}
	assertJSON(t, out, `{"status":200}`)
}

func TestInsecureRedirectRejected(t *testing.T) {
	isolateTestEnvironment(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.2/api/v1/health", http.StatusFound)
	}))
	defer server.Close()

	_, _, err := runAityp("--base-url", server.URL, "health")
	if err == nil || !strings.Contains(err.Error(), "aityp requests must use HTTPS") {
		t.Fatalf("insecure redirect error = %v", err)
	}
}

func isolateTestEnvironment(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("AITYP_BASE_URL", "")
	t.Setenv("AITYP_CONTEXT", "")
	t.Setenv("RSH_RETRY", "0")
	return filepath.Join(root, "config", "sicli", "aityp")
}

func runAityp(args ...string) (stdout, stderr string, err error) {
	var out, diagnostics bytes.Buffer
	err = Run(append([]string{"aityp"}, args...), "0.6.0", "0123456789ab", &out, &diagnostics)
	return out.String(), diagnostics.String(), err
}

func assertJSON(t *testing.T, got, want string) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal([]byte(got), &gotValue); err != nil {
		t.Fatalf("invalid JSON %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("invalid expected JSON %q: %v", want, err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("response JSON = %s, want %s", got, want)
	}
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fmt.Fprint(w, body)
}
