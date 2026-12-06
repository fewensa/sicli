package aityprt

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/pelletier/go-toml/v2"
)

const defaultBaseURL = "https://docker.aityp.com"

func extractBaseURL(args []string) (value string, found bool, filtered []string, err error) {
	filtered = []string{args[0]}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			filtered = append(filtered, args[i:]...)
			break
		}
		name, inline, hasValue := strings.Cut(arg, "=")
		if name != "--base-url" {
			filtered = append(filtered, arg)
			continue
		}
		if found {
			return "", false, nil, fmt.Errorf("--base-url may only be specified once")
		}
		if !hasValue {
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				return "", false, nil, fmt.Errorf("--base-url requires a value")
			}
			i++
			inline = args[i]
		}
		value, found = inline, true
	}
	return value, found, filtered, nil
}

func resolveBaseURL(selection contextflow.Selection, flagValue string, flagSet bool) (string, error) {
	if flagSet {
		return normalizeBaseURL(flagValue, "--base-url")
	}
	if value := strings.TrimSpace(os.Getenv("AITYP_BASE_URL")); value != "" {
		return normalizeBaseURL(value, "AITYP_BASE_URL")
	}
	if selection.ConfigDir != "" {
		path := filepath.Join(selection.ConfigDir, "config.toml")
		data, err := os.ReadFile(path)
		if err == nil {
			var file struct {
				BaseURL string `toml:"base_url"`
			}
			if err := toml.Unmarshal(data, &file); err != nil {
				return "", fmt.Errorf("parse %s: %w", path, err)
			}
			if strings.TrimSpace(file.BaseURL) != "" {
				return normalizeBaseURL(file.BaseURL, path)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("read %s: %w", path, err)
		}
	}
	return defaultBaseURL, nil
}

func normalizeBaseURL(value, source string) (string, error) {
	raw := strings.TrimSpace(value)
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme == "" {
		return "", fmt.Errorf("%s must be an absolute URL", source)
	}
	if !allowedScheme(u) {
		return "", fmt.Errorf("%s must use HTTPS (HTTP is allowed for localhost and 127.0.0.1)", source)
	}
	if u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return "", fmt.Errorf("%s must not include credentials, a query, or a fragment", source)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func allowedScheme(u *url.URL) bool {
	host := u.Hostname()
	return u.Scheme == "https" ||
		u.Scheme == "http" && (strings.EqualFold(host, "localhost") || host == "127.0.0.1")
}
