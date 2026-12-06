// Package aityp provides the embedded API description for the aityp CLI.
package aityp

import _ "embed"

//go:embed openapi.json
var openAPI string

// OpenAPI returns the bundled OpenAPI document.
func OpenAPI() string { return openAPI }
