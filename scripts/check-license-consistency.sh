#!/usr/bin/env bash

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail() {
  echo "license consistency check failed: $*" >&2
  exit 1
}

[[ "$(head -n 1 LICENSE)" == "MIT License" ]] || fail "root LICENSE is not MIT"

license_copies=(
  go/LICENSE
  node/LICENSE
  python/operon_sdk/LICENSE
  java/LICENSE
  java/src/main/resources/META-INF/LICENSE
  dotnet/LICENSE
  rust/operon-sdk/LICENSE
)

for license_copy in "${license_copies[@]}"; do
  [[ -f "$license_copy" ]] || fail "$license_copy is missing"
  cmp -s LICENSE "$license_copy" || fail "$license_copy differs from root LICENSE"
done

rg -Fq 'MIT. See [LICENSE](LICENSE).' README.md || fail "root README does not declare MIT"
rg -Fq 'licensed under MIT.' go/README.md || fail "Go README does not declare MIT"

language_readmes=(
  node/README.md
  python/README.md
  python/operon_sdk/README.md
  java/README.md
  dotnet/README.md
  rust/README.md
  rust/operon-sdk/README.md
)

for readme in "${language_readmes[@]}"; do
  rg -Fq 'Licensed under MIT.' "$readme" || fail "$readme does not declare MIT"
done

node -e '
  const packageJson = require("./node/package.json");
  if (packageJson.license !== "MIT") process.exit(1);
' || fail "Node package metadata is not MIT"

node -e '
  const lockfile = require("./node/package-lock.json");
  if (lockfile.packages[""].license !== "MIT") process.exit(1);
' || fail "Node lockfile root package metadata is not MIT"

rg -Fq 'license = "MIT"' python/operon_sdk/pyproject.toml || fail "Python package metadata is not MIT"
rg -Fq 'license-files = ["LICENSE"]' python/operon_sdk/pyproject.toml || fail "Python package does not include LICENSE"
rg -Fq '<name>MIT License</name>' java/pom.xml || fail "Java package metadata is not MIT"
rg -Fq '<url>https://opensource.org/license/mit</url>' java/pom.xml || fail "Java MIT license URL is missing"
rg -Fq '<PackageLicenseExpression>MIT</PackageLicenseExpression>' dotnet/Operon.Sdk/Operon.Sdk.csproj || fail ".NET package metadata is not MIT"
rg -Fq '<None Include="../LICENSE" Pack="true" PackagePath="/" />' dotnet/Operon.Sdk/Operon.Sdk.csproj || fail ".NET package does not include LICENSE"
rg -Fq 'license = "MIT"' rust/operon-sdk/Cargo.toml || fail "Rust package metadata is not MIT"

if apache_references="$(git grep -n -E 'Apache-2\.0|Apache License|Apache Software License' -- ':!node/package-lock.json' ':!scripts/check-license-consistency.sh' || true)" && [[ -n "$apache_references" ]]; then
  echo "$apache_references" >&2
  fail "first-party Apache license references remain"
fi

echo "MIT license consistency check passed"
