# Shared Auth Client Library

A Go library for validating JWT tokens issued by auth-service using JWKS. This library is shared across all Codevertex microservices for consistent authentication and authorization.

**Repository:** `github.com/Bengo-Hub/shared-auth-client`

## Installation

### Production (Recommended)

Import as a Go module in your service:

```go
require (
    github.com/Bengo-Hub/shared-auth-client v0.1.0
)
```

### Local Development (Go Workspace)

When developing locally, clone all repositories into a parent directory (e.g., `Codevertex/`) and use `go.work`:

```bash
# Clone repositories
cd Codevertex/
git clone https://github.com/Bengo-Hub/shared-auth-client.git shared/auth-client
git clone https://github.com/Bengo-Hub/ordering-backend.git ordering-service/ordering-backend
git clone https://github.com/Bengo-Hub/notifications-api.git notifications-service/notifications-api
# ... clone other services

# Create go.work at Codevertex root
cd Codevertex/
go work init ./shared/auth-client ./ordering-service/ordering-backend ./notifications-service/notifications-api
```

See [DEPLOYMENT.md](./DEPLOYMENT.md) for detailed deployment strategies and CI/CD configuration.

## Usage

### Chi Router

```go
import (
    authclient "github.com/Bengo-Hub/shared-auth-client"
)

// Initialize validator
config := authclient.DefaultConfig(
    "https://sso.codevertexafrica.com/api/v1/.well-known/jwks.json",
    "https://sso.codevertexafrica.com",
    "codevertex",
)
validator, err := authclient.NewValidator(config)
if err != nil {
    log.Fatal(err)
}
defer validator.Stop()

// Create middleware
authMiddleware := authclient.NewAuthMiddleware(validator)

// Apply to routes
router.Route("/api/v1", func(r chi.Router) {
    r.Use(authMiddleware.RequireAuth)
    // Protected routes...
})

// Extract claims in handler
claims, ok := authclient.ClaimsFromContext(r.Context())
if !ok {
    http.Error(w, "unauthorized", http.StatusUnauthorized)
    return
}

userID, _ := claims.UserID()
tenantID, _ := claims.TenantUUID()
```

### Gin Router

```go
import (
    authclient "github.com/Bengo-Hub/shared-auth-client"
    "github.com/gin-gonic/gin"
)

// Initialize validator (same as above)
validator, _ := authclient.NewValidator(config)
authMiddleware := authclient.NewAuthMiddleware(validator)

// Apply middleware
router.Use(authclient.GinMiddleware(authMiddleware))

// Extract claims
claims, ok := authclient.ClaimsFromGinContext(c)
if !ok {
    c.AbortWithStatusJSON(401, gin.H{"error": "unauthorized"})
    return
}

// Require specific scopes
router.Use(authclient.GinRequireScope("read:orders", "write:orders"))
```

### API Key Authentication (Fallback)

Services can optionally enable API key authentication as a fallback when JWT tokens are not provided:

```go
import (
    authclient "github.com/Bengo-Hub/shared-auth-client"
)

// Initialize JWT validator
validator, _ := authclient.NewValidator(config)

// Initialize API key validator (optional)
apiKeyValidator := authclient.NewAPIKeyValidator("https://auth.codevertex.local:4101", nil)

// Create middleware with API key fallback
authMiddleware := authclient.NewAuthMiddlewareWithAPIKey(validator, apiKeyValidator)

// Apply middleware (will accept both JWT Bearer tokens and X-API-Key headers)
router.Use(authclient.GinMiddleware(authMiddleware))
```

**API Key Format:**
- API keys are generated via `POST /api/v1/admin/api-keys` in auth-service
- Clients send API keys in the `X-API-Key` header
- API keys are validated against auth-service and cached for 5 minutes
- API keys return synthetic claims with `tenant_id` and `scopes` from the key configuration

### Saved user signatures (documents and approvals)

auth-api keeps one signature per user. A service prints it on a PDF with `SignatureClient`:

```go
sigs := authclient.NewSignatureClient(cfg.AuthURL, cfg.InternalServiceKey, nil) // one per service

png, version, err := sigs.UserSignatureInTenant(ctx, tenantID, approverID)
// png == nil and err == nil: the user has no signature, print a blank line.
// err != nil: auth-api did not answer after 3 attempts; print a blank line too, never fail the document.
_ = version // changes on every replacement; use it in any cache key of your own

// Drop the cached copy when the user replaces or deletes their signature:
// subscribe to authclient.EventUserSignatureUpdated and call
authclient.InvalidateUserSignature(userID)
```

I keep the image in memory only (LRU keyed by user, checked against the version) and cache the lookup for at most 5 minutes. Retries are bounded (3 attempts, exponential backoff with jitter) and an expired link is renewed automatically.

## Features

- ✅ JWKS fetching and caching with automatic refresh
- ✅ RS256 signature validation
- ✅ Issuer and audience validation
- ✅ Scope checking helpers (`HasScope`, `HasAnyScope`, `HasAllScopes`)
- ✅ HTTP middleware for chi and gin routers
- ✅ Production-ready with error handling and observability hooks
- ✅ Thread-safe key caching with singleflight deduplication
- ✅ `SyncUser` method for syncing identities across services

### Outlet-bound App keys (v0.21.1)

An App can act for one outlet of its business (auth-api sets it when a business joins another as an outlet). Key validation then returns `outlet_id`, `APIKeyValidationResult.ToClaims()` puts it in `Claims.OutletID`, and a client_credentials token carries the same `outlet_id` claim. A service therefore scopes such a key exactly as it scopes a user signed in to that outlet. Keys without an outlet are unchanged.

### A tenant's App key is not a trusted service (v0.22.0)

auth-api returns an App's type as its `service`, so every App key has `IsService`, a tenant's own included. From v0.22.0 a tenant's App key also has `Claims.IsTenantApp`, and two helpers say what a check usually means:

- `claims.TrustedService()`: an internal service caller, never a tenant's App key. Use it where a check lets services through (RBAC, outlet limits).
- `claims.ActsForAnyTenant()`: the signed platform-owner claim only. Use it where the caller may name the tenant in a header or the body. Platform App keys have it through the superuser role.

`authMiddleware.WithService("inventory")` makes the middleware accept a tenant's App key only with a scope for that service (`inventory:...` or `*`); any other tenant key gets 403 `key has no scope for inventory`. Platform keys and user tokens are unaffected, and a middleware without `WithService` behaves as before. A service that validates keys on its own path applies the same rule with `authclient.ScopeCovers(result.Scopes, "notifications")` (v0.22.1).

## Configuration

```go
config := authclient.Config{
    JWKSUrl:         "https://sso.codevertexafrica.com/api/v1/.well-known/jwks.json",
    Issuer:          "https://sso.codevertexafrica.com",
    Audience:        "codevertex",
    CacheTTL:        1 * time.Hour,        // How long to cache JWKS
    RefreshInterval: 5 * time.Minute,      // Background refresh interval
    HTTPClient:      &http.Client{Timeout: 10 * time.Second},
}
```

## Deployment

See [DEPLOYMENT.md](./DEPLOYMENT.md) for:
- Production deployment strategies
- CI/CD configuration examples
- Versioning strategy
- Troubleshooting guide

