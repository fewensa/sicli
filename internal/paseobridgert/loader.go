package paseobridgert

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/pb33f/libopenapi"
	restish "github.com/rest-sh/restish/v2"
)

// SpecLoader retains business operations and excludes documentation assets.
// Every retained operation uses our handler, including public operations, so
// generated requests and writes cannot bypass the safety gate through security: [].
type SpecLoader struct{}

func (SpecLoader) Priority() int { return 100 }
func (SpecLoader) Detect(_ string, b []byte) bool {
	var d struct {
		OpenAPI string `json:"openapi"`
	}
	return json.Unmarshal(b, &d) == nil && strings.HasPrefix(d.OpenAPI, "3.")
}
func (SpecLoader) LoadWithOptions(body []byte, opts restish.LoadOptions) (*restish.APISpec, error) {
	fixed, err := fixSpec(body)
	if err != nil {
		return nil, err
	}
	doc, err := libopenapi.NewDocument(fixed)
	if err != nil {
		return nil, err
	}
	return &restish.APISpec{ContentType: "application/json", Raw: body, Document: doc, RequestedURL: opts.RequestedURL, SourceURL: opts.SourceURL, LocalPath: opts.LocalPath, AllowCrossOrigin: false}, nil
}
func fixSpec(body []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.") {
		return nil, fmt.Errorf("expected OpenAPI 3 JSON")
	}
	if err := rejectRefs(doc); err != nil {
		return nil, err
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("OpenAPI paths missing")
	}
	for path, raw := range paths {
		if path == "/api/v1/openapi" || strings.HasPrefix(path, "/api/v1/openapi.") || strings.HasPrefix(path, "/api/v1/openapi/") {
			delete(paths, path)
			continue
		}
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for method, rawOp := range item {
			switch method {
			case "get", "post", "put", "patch", "delete", "head", "options":
			default:
				continue
			}
			op, ok := rawOp.(map[string]any)
			if !ok {
				continue
			}
			security, exists := op["security"]
			if !exists {
				security = doc["security"]
			}
			supported := security == nil
			if entries, ok := security.([]any); ok {
				supported = len(entries) == 0
				for _, entry := range entries {
					if req, ok := entry.(map[string]any); ok && len(req) == 1 {
						if _, ok := req[securitySchemeName]; ok {
							supported = true
						}
					}
				}
			}
			if !supported {
				delete(item, method)
				continue
			}
			op["security"] = []any{map[string]any{securitySchemeName: []any{}}}
		}
		if len(item) == 0 {
			delete(paths, path)
		}
	}
	ensureCreateDeletePaths(paths)
	// Use the configured API origin, never a server address supplied by the spec.
	delete(doc, "servers")
	for _, raw := range paths {
		if item, ok := raw.(map[string]any); ok {
			delete(item, "servers")
			for _, rawOp := range item {
				if op, ok := rawOp.(map[string]any); ok {
					delete(op, "servers")
				}
			}
		}
	}
	return json.Marshal(doc)
}
func rejectRefs(node any) error {
	switch v := node.(type) {
	case map[string]any:
		for k, item := range v {
			if k == "$ref" {
				ref, _ := item.(string)
				if _, isReference := item.(string); isReference && !strings.HasPrefix(ref, "#/") {
					return fmt.Errorf("external OpenAPI references are unsupported")
				}
			}
			if err := rejectRefs(item); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rejectRefs(item); err != nil {
				return err
			}
		}
	}
	return nil
}
func validateOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid API origin")
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("paseo-bridge Base URL must be an origin without a path")
	}
	return nil
}
func ensureCreateDeletePaths(paths map[string]any) {
	hostParam := map[string]any{
		"in": "path", "name": "host", "required": true,
		"schema": map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9-]{0,62}$"},
	}
	agentParam := map[string]any{
		"in": "path", "name": "agent", "required": true,
		"schema": map[string]any{"type": "string", "pattern": "^[a-zA-Z0-9_-]{1,128}$"},
	}
	if _, exists := paths["/api/v1/hosts/{host}/agents"]; !exists {
		paths["/api/v1/hosts/{host}/agents"] = map[string]any{
			"post": map[string]any{
				"operationId":         "createAgent",
				"summary":             "Create a standalone agent on a host",
				"description":         "Creates an independent agent (and optionally a new workspace if workspaceTitle is provided without workspaceId) without injecting into an existing agent session.",
				"tags":                []any{"create"},
				"x-bridge-operations": []any{"create"},
				"security":            []any{map[string]any{securitySchemeName: []any{}}},
				"parameters":          []any{hostParam},
				"requestBody": map[string]any{
					"required": true,
					"content": map[string]any{
						"application/json": map[string]any{
							"schema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"cwd":              map[string]any{"type": "string", "minLength": 1, "maxLength": 4096},
									"title":            map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
									"workspaceId":      map[string]any{"type": "string", "pattern": "^wks_[a-f0-9]{16}$"},
									"workspaceTitle":   map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
									"provider":         map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "default": "codex"},
									"model":            map[string]any{"type": "string", "minLength": 1, "maxLength": 256},
									"modeId":           map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
									"thinkingOptionId": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
									"prompt":           map[string]any{"type": "string", "minLength": 1, "maxLength": 65536},
									"labels":           map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "maxLength": 512}},
								},
								"required":             []any{"cwd"},
								"additionalProperties": false,
							},
						},
					},
				},
				"responses": map[string]any{
					"200": map[string]any{
						"description": "Created agent snapshot.",
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{"type": "object"},
							},
						},
					},
				},
			},
		}
	}
	if item, ok := paths["/api/v1/hosts/{host}/agents/{agent}"].(map[string]any); ok {
		if _, hasDel := item["delete"]; !hasDel {
			item["delete"] = map[string]any{
				"operationId":         "deleteAgent",
				"summary":             "Delete an agent on a host",
				"description":         "Deletes the specified agent on the target host.",
				"tags":                []any{"delete"},
				"x-bridge-operations": []any{"delete"},
				"security":            []any{map[string]any{securitySchemeName: []any{}}},
				"parameters":          []any{hostParam, agentParam},
				"responses": map[string]any{
					"200": map[string]any{
						"description": "Deleted agent.",
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{"type": "object"},
							},
						},
					},
				},
			}
		}
	}
}
