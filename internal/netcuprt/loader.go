package netcuprt

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/pb33f/libopenapi"
	restish "github.com/rest-sh/restish/v2"
)

// SpecLoader normalizes the Netcup SCP OpenAPI 3.1 document for Restish:
// - assigns clean tag groups and unique deterministic operationIds
// - binds every operation to the netcupOAuth security scheme so the write guard cannot be bypassed
// - strips spec-supplied servers and rejects external $ref pointers
type SpecLoader struct{}

func (SpecLoader) Priority() int { return 100 }

func (SpecLoader) Detect(_ string, body []byte) bool {
	var d struct {
		OpenAPI string `json:"openapi"`
	}
	return json.Unmarshal(body, &d) == nil && strings.HasPrefix(d.OpenAPI, "3.")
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
	return &restish.APISpec{
		ContentType:      "application/json",
		Raw:              fixed,
		Document:         doc,
		RequestedURL:     opts.RequestedURL,
		SourceURL:        opts.SourceURL,
		LocalPath:        opts.LocalPath,
		AllowCrossOrigin: false,
	}, nil
}

var tagAliases = map[string]string{
	"servers":           "servers",
	"server disks":      "disks",
	"server firewalls":  "firewalls",
	"server iso":        "iso",
	"server images":     "images",
	"server metrics":    "metrics",
	"server networking": "networking",
	"server snapshots":  "snapshots",
	"tasks":             "tasks",
	"users":             "users",
	"encryption keys":   "encryption-keys",
	"miscellaneous":     "misc",
}

// knownOperationIDs maps "<METHOD> <path>" to crisp, memorable subcommand names.
// Restish strips the group prefix when CommandLayout is "tags", so names remain
// short and unambiguous inside each group (e.g. `netcup servers list`, `netcup iso attach`).
var knownOperationIDs = map[string]string{
	// Miscellaneous
	"GET /api/ping":           "ping",
	"GET /api/v1/maintenance": "maintenance",

	// Encryption Keys
	"GET /api/v1/encryption-keys": "list",

	// Servers
	"GET /api/v1/servers":                                 "list",
	"GET /api/v1/servers/{serverId}":                      "get",
	"PATCH /api/v1/servers/{serverId}":                    "update",
	"GET /api/v1/servers/{serverId}/gpu-driver":           "gpu-driver",
	"GET /api/v1/servers/{serverId}/guest-agent":          "guest-agent",
	"GET /api/v1/servers/{serverId}/guest-agent/status":   "guest-agent-status",
	"GET /api/v1/servers/{serverId}/logs":                 "logs",
	"GET /api/v1/servers/{serverId}/rescuesystem":         "rescue-status",
	"POST /api/v1/servers/{serverId}/rescuesystem":        "rescue-activate",
	"DELETE /api/v1/servers/{serverId}/rescuesystem":      "rescue-deactivate",
	"POST /api/v1/servers/{serverId}/storageoptimization": "optimize-storage",

	// Server Disks
	"GET /api/v1/servers/{serverId}/disks":                     "list",
	"PATCH /api/v1/servers/{serverId}/disks":                   "update-driver",
	"GET /api/v1/servers/{serverId}/disks/supported-drivers":   "supported-drivers",
	"GET /api/v1/servers/{serverId}/disks/{diskName}":          "get",
	"POST /api/v1/servers/{serverId}/disks/{diskName}:format":  "format",

	// Server ISO
	"GET /api/v1/servers/{serverId}/iso":                              "get",
	"POST /api/v1/servers/{serverId}/iso":                             "attach",
	"DELETE /api/v1/servers/{serverId}/iso":                           "detach",
	"GET /api/v1/servers/{serverId}/isoimages":                        "list-images",
	"GET /api/v1/users/{userId}/isos":                                 "list-user-isos",
	"GET /api/v1/users/{userId}/isos/{key}":                           "get-user-iso",
	"POST /api/v1/users/{userId}/isos/{key}":                          "prepare-upload",
	"DELETE /api/v1/users/{userId}/isos/{key}":                        "delete-user-iso",
	"PUT /api/v1/users/{userId}/isos/{key}/{uploadId}":                "complete-upload",
	"GET /api/v1/users/{userId}/isos/{key}/{uploadId}/parts/{partNumber}": "get-upload-part-url",

	// Server Images
	"POST /api/v1/servers/{serverId}/image":                                "setup",
	"GET /api/v1/servers/{serverId}/imageflavours":                         "list-flavours",
	"POST /api/v1/servers/{serverId}/user-image":                           "setup-user-image",
	"GET /api/v1/users/{userId}/images":                                    "list-user-images",
	"GET /api/v1/users/{userId}/images/{key}":                              "get-user-image",
	"POST /api/v1/users/{userId}/images/{key}":                             "prepare-upload",
	"DELETE /api/v1/users/{userId}/images/{key}":                           "delete-user-image",
	"PUT /api/v1/users/{userId}/images/{key}/{uploadId}":                   "complete-upload",
	"GET /api/v1/users/{userId}/images/{key}/{uploadId}/parts/{partNumber}": "get-upload-part-url",

	// Server Firewalls
	"GET /api/v1/servers/{serverId}/interfaces/{mac}/firewall":                        "get",
	"PUT /api/v1/servers/{serverId}/interfaces/{mac}/firewall":                        "set",
	"POST /api/v1/servers/{serverId}/interfaces/{mac}/firewall:reapply":               "reapply",
	"POST /api/v1/servers/{serverId}/interfaces/{mac}/firewall:restore-copied-policies": "restore-copied-policies",
	"GET /api/v1/users/{userId}/firewall-policies":                                    "list-policies",
	"POST /api/v1/users/{userId}/firewall-policies":                                   "create-policy",
	"GET /api/v1/users/{userId}/firewall-policies/{id}":                               "get-policy",
	"PUT /api/v1/users/{userId}/firewall-policies/{id}":                               "update-policy",
	"DELETE /api/v1/users/{userId}/firewall-policies/{id}":                            "delete-policy",

	// Server Metrics
	"GET /api/v1/servers/{serverId}/metrics/cpu":            "cpu",
	"GET /api/v1/servers/{serverId}/metrics/disk":           "disk",
	"GET /api/v1/servers/{serverId}/metrics/network":        "network",
	"GET /api/v1/servers/{serverId}/metrics/network/packet": "network-packet",

	// Server Networking
	"POST /api/v1/rdns/ipv4":                       "set-rdns-v4",
	"GET /api/v1/rdns/ipv4/{ip}":                   "get-rdns-v4",
	"DELETE /api/v1/rdns/ipv4/{ip}":                "delete-rdns-v4",
	"POST /api/v1/rdns/ipv6":                       "set-rdns-v6",
	"GET /api/v1/rdns/ipv6/{ip}":                   "get-rdns-v6",
	"DELETE /api/v1/rdns/ipv6/{ip}":                "delete-rdns-v6",
	"GET /api/v1/servers/{serverId}/interfaces":    "list-interfaces",
	"POST /api/v1/servers/{serverId}/interfaces":   "create-interface",
	"GET /api/v1/servers/{serverId}/interfaces/{mac}":    "get-interface",
	"PUT /api/v1/servers/{serverId}/interfaces/{mac}":    "update-interface",
	"DELETE /api/v1/servers/{serverId}/interfaces/{mac}": "delete-interface",
	"GET /api/v1/users/{userId}/failoverips/v4":          "list-failover-v4",
	"PATCH /api/v1/users/{userId}/failoverips/v4/{id}":   "route-failover-v4",
	"GET /api/v1/users/{userId}/failoverips/v6":          "list-failover-v6",
	"PATCH /api/v1/users/{userId}/failoverips/v6/{id}":   "route-failover-v6",
	"GET /api/v1/users/{userId}/vlans":                   "list-vlans",
	"GET /api/v1/users/{userId}/vlans/{vlanId}":          "get-user-vlan",
	"PUT /api/v1/users/{userId}/vlans/{vlanId}":          "update-vlan",
	"GET /api/v1/vlans/{vlanId}":                         "get-vlan",

	// Server Snapshots
	"GET /api/v1/servers/{serverId}/snapshots":               "list",
	"POST /api/v1/servers/{serverId}/snapshots":              "create",
	"GET /api/v1/servers/{serverId}/snapshots/{name}":        "get",
	"DELETE /api/v1/servers/{serverId}/snapshots/{name}":     "delete",
	"POST /api/v1/servers/{serverId}/snapshots/{name}/export": "export",
	"POST /api/v1/servers/{serverId}/snapshots/{name}/revert": "revert",
	"POST /api/v1/servers/{serverId}/snapshots:dryrun":       "dryrun",

	// Tasks
	"GET /api/v1/tasks":               "list",
	"GET /api/v1/tasks/{uuid}":        "get",
	"PUT /api/v1/tasks/{uuid}:cancel": "cancel",

	// Users
	"GET /api/v1/users/{userId}":               "get",
	"PUT /api/v1/users/{userId}":               "update",
	"GET /api/v1/users/{userId}/logs":          "logs",
	"GET /api/v1/users/{userId}/ssh-keys":      "list-ssh-keys",
	"POST /api/v1/users/{userId}/ssh-keys":     "create-ssh-key",
	"DELETE /api/v1/users/{userId}/ssh-keys/{id}": "delete-ssh-key",
}

var nonSlugChars = regexp.MustCompile(`[^a-z0-9]+`)

func normalizeTag(raw string) string {
	key := strings.ToLower(strings.TrimSpace(raw))
	if mapped, ok := tagAliases[key]; ok {
		return mapped
	}
	slug := strings.Trim(nonSlugChars.ReplaceAllString(key, "-"), "-")
	if slug == "" {
		return "misc"
	}
	return slug
}

func synthesizeOperationID(method, path string) string {
	clean := strings.TrimPrefix(path, "/api/v1/")
	clean = strings.TrimPrefix(clean, "/api/")
	var parts []string
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			continue
		}
		seg = strings.ReplaceAll(seg, ":", "-")
		seg = strings.Trim(nonSlugChars.ReplaceAllString(strings.ToLower(seg), "-"), "-")
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	base := strings.ToLower(method)
	if len(parts) > 0 {
		base += "-" + strings.Join(parts, "-")
	}
	return base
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

	// Replace securitySchemes with our custom Restish bearer scheme so every
	// operation routes through OAuthHandler and NETCUP_WRITE_MODE enforcement.
	components, ok := doc["components"].(map[string]any)
	if !ok {
		components = map[string]any{}
		doc["components"] = components
	}
	components["securitySchemes"] = map[string]any{
		securitySchemeName: map[string]any{
			"type":   "http",
			"scheme": "bearer",
		},
	}

	// Sort paths for deterministic operationId disambiguation.
	pathKeys := make([]string, 0, len(paths))
	for p := range paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	usedOpIDsByTag := make(map[string]map[string]bool)
	methods := []string{"get", "post", "put", "patch", "delete", "head", "options"}

	for _, path := range pathKeys {
		// Exclude meta/documentation endpoints from the operational CLI surface.
		if path == "/api/v1/openapi" || strings.HasPrefix(path, "/api/v1/openapi/") || strings.HasPrefix(path, "/api/v1/openapi.") {
			delete(paths, path)
			continue
		}
		item, ok := paths[path].(map[string]any)
		if !ok {
			continue
		}
		delete(item, "servers")

		for _, method := range methods {
			rawOp, exists := item[method]
			if !exists {
				continue
			}
			op, ok := rawOp.(map[string]any)
			if !ok {
				continue
			}
			delete(op, "servers")

			tag := "misc"
			if rawTags, ok := op["tags"].([]any); ok && len(rawTags) > 0 {
				if first, ok := rawTags[0].(string); ok && strings.TrimSpace(first) != "" {
					tag = normalizeTag(first)
				}
			}
			op["tags"] = []any{tag}

			key := strings.ToUpper(method) + " " + path
			opID, ok := knownOperationIDs[key]
			if !ok {
				if existing, _ := op["operationId"].(string); strings.TrimSpace(existing) != "" {
					opID = strings.TrimSpace(existing)
				} else {
					opID = synthesizeOperationID(method, path)
				}
			}
			// Under CommandLayout "tags", Restish scopes command names per tag,
			// so clean leaf operationIds (list/get/update/attach/ping) render as
			// `netcup servers list`, `netcup disks list`, `netcup misc ping`.
			tagOps := usedOpIDsByTag[tag]
			if tagOps == nil {
				tagOps = make(map[string]bool)
				usedOpIDsByTag[tag] = tagOps
			}
			finalOpID := opID
			if tagOps[finalOpID] {
				for n := 2; ; n++ {
					cand := fmt.Sprintf("%s-%d", opID, n)
					if !tagOps[cand] {
						finalOpID = cand
						break
					}
				}
			}
			tagOps[finalOpID] = true
			op["operationId"] = finalOpID

			// Ensure every operation carries a concise summary for --help output.
			if s, _ := op["summary"].(string); strings.TrimSpace(s) == "" {
				op["summary"] = strings.ToUpper(method) + " " + path
			}

			op["security"] = []any{map[string]any{securitySchemeName: []any{}}}
		}
	}

	// Normalize top-level tags list if present.
	if rawTags, ok := doc["tags"].([]any); ok {
		seen := make(map[string]bool)
		normalized := make([]any, 0, len(rawTags))
		for _, rt := range rawTags {
			tm, ok := rt.(map[string]any)
			if !ok {
				continue
			}
			name, _ := tm["name"].(string)
			norm := normalizeTag(name)
			if seen[norm] {
				continue
			}
			seen[norm] = true
			tm["name"] = norm
			normalized = append(normalized, tm)
		}
		doc["tags"] = normalized
	}

	delete(doc, "servers")
	return json.Marshal(doc)
}

func rejectRefs(node any) error {
	switch v := node.(type) {
	case map[string]any:
		for k, item := range v {
			if k == "$ref" {
				if ref, isStr := item.(string); isStr && !strings.HasPrefix(ref, "#/") {
					return fmt.Errorf("external OpenAPI references are unsupported: %s", ref)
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
