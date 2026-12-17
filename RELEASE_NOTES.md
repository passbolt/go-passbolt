go-passbolt v0.8.5 fixes V5 Resources using the default icon failing schema validation, and moves to the latest Go patch releases.

Since v0.8.4, the SDK validates Resource metadata against the JSON schemas it bundles. Those schemas required the icon value to be a non-negative integer, but the Passbolt browser extension stores `null` there for a Resource that keeps the default icon. Such Resources failed validation on read as well as on write, so the `helper` package returned `ErrSchemaValidation` when decrypting or updating them. Every V5 schema now accepts a null icon value, and a negative value is still rejected.

The SDK is built and tested with Go 1.27.5 and now requires Go 1.26.12 or later. Dependencies are updated. There are no changes to the exported API.

Many thanks to everyone who provided feedback, reported bugs, and contributed to making Passbolt better!

## Changelogs
### Fixed
- PB-57250 Accept a null icon value in V5 Resource metadata, which the browser extension stores for the default icon

### Maintenance
- PB-56379 Bump Go version to 1.26.11/1.27.4
- PB-57244 Bump Go version to 1.26.12/1.27.5
- PB-57346 Update Go dependencies
- Renovate: Update module golang.org/x/crypto to v0.59.0
- Renovate: Update module github.com/testcontainers/testcontainers-go to v0.45.0
- Renovate: Update dependency golangci/golangci-lint to v2.15
- Renovate: Update actions/setup-go action to v7.1.0
- PB-56536 Update CONTRIBUTING.md and the issue template
- Sync .pre-commit-config.yaml and .yamllint.yaml via IaC
