// Package netcup provides the embedded API description for the netcup CLI.
package netcup

import _ "embed"

//go:embed openapi.json
var openAPI string

// OpenAPI returns the bundled Netcup SCP OpenAPI 3.1 document.
func OpenAPI() string { return openAPI }
