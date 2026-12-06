# laravel-go-posthog

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-posthog.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-posthog)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Host-agnostic PostHog integration for Laravel for Go: server-side capture/batch/exceptions, cached feature flags, consent-aware config, and reverse proxy.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-posthog
```

## Key Features

- Server-side event capture, batch ingestion, exception tracking, and `$device_id` identity linking.
- Cached server-side feature flag evaluation (`FeatureFlagsResponse`) with US/EU/self-hosted host support.
- Consent-aware `ClientConfig` builder pairing cleanly with `laravel-go-cookie-consent` for cookieless mode.
- Opt-in allowlisted first-party reverse proxy to bypass ad blockers safely.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-posthog"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			posthog.New(),
		},
	}
}

// Retrieve inside any handler:
// ph := posthog.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
