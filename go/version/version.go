package version

import "strings"

var buildVersion = "v2.0.0"

// String returns the semantic version of the SDK. Override via ldflags, e.g.:
// go build -ldflags "-X github.com/operon-cloud/operon-sdk/go/v2/version.buildVersion=v2.0.1".
func String() string {
	return strings.TrimSpace(buildVersion)
}
