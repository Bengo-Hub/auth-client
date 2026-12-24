package authclient

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type contextKey string

const claimsContextKey contextKey = "auth_claims"

// AuthMiddleware provides JWT-backed authentication middleware with API key fallback.
type AuthMiddleware struct {
	validator       *Validator
	apiKeyValidator *APIKeyValidator
	// service, when set, is the service this middleware guards: a tenant's App key then needs a
	// scope for it (WithService).
	service string
}

// WithService names the service this middleware guards. A tenant's own App key is then accepted
// only with a scope for it ("<service>:..." or "*"), so a key made for one service (The Nook's
// site key, scoped to notifications) cannot be used on another. Platform keys and user tokens
// are unaffected.
func (a *AuthMiddleware) WithService(name string) *AuthMiddleware {
	a.service = strings.TrimSpace(name)
	return a
}

// ScopeCovers reports whether one of an App key's scopes grants the service ("<service>",
// "<service>:..." or "*"). A service with its own key path uses it as WithService does.
func ScopeCovers(scopes []string, service string) bool {
	for _, s := range scopes {
		if s == "*" || s == service || strings.HasPrefix(s, service+":") {
			return true
		}
	}
	return false
}

// NewAuthMiddleware creates a new instance with JWT validator only.
func NewAuthMiddleware(validator *Validator) *AuthMiddleware {
	return &AuthMiddleware{validator: validator}
}

// NewAuthMiddlewareWithAPIKey creates a new instance with both JWT validator and API key validator.
func NewAuthMiddlewareWithAPIKey(validator *Validator, apiKeyValidator *APIKeyValidator) *AuthMiddleware {
	return &AuthMiddleware{
		validator:       validator,
		apiKeyValidator: apiKeyValidator,
	}
}

// RequireAuth ensures incoming requests possess a valid bearer token or API key.
func (a *AuthMiddleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		var jwtErr error

		// Try JWT Bearer token first
		if authHeader != "" && strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			tokenStr := strings.TrimSpace(authHeader[7:])
			claims, err := a.validator.ValidateToken(tokenStr)
			jwtErr = err
			if err == nil {
				ctx := context.WithValue(r.Context(), claimsContextKey, claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// Fallback to API key if JWT validation failed or no Bearer token
		if a.apiKeyValidator != nil {
			apiKey := r.Header.Get("X-API-Key")
			if apiKey != "" {
				result, err := a.apiKeyValidator.ValidateAPIKeyFull(r.Context(), apiKey)
				if err == nil {
					// Convert API key result to Claims for consistent handling
					claims := result.ToClaims()
					// Store client_id in Subject for API keys
					claims.Subject = result.ClientID
					if a.service != "" && claims.IsTenantApp && !ScopeCovers(result.Scopes, a.service) {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusForbidden)
						_ = json.NewEncoder(w).Encode(map[string]any{"error": "key has no scope for " + a.service, "code": "forbidden"})
						return
					}
					ctx := context.WithValue(r.Context(), claimsContextKey, claims)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
		}

		if errors.Is(jwtErr, ErrKeysUnavailable) {
			writeKeysUnavailable(w)
			return
		}
		writeAuthError(w, http.StatusUnauthorized, "missing bearer token or API key")
	})
}

// Middleware creates HTTP middleware that validates JWT tokens.
// Deprecated: Use AuthMiddleware.RequireAuth instead.
func Middleware(validator *Validator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" || !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
				writeAuthError(w, http.StatusUnauthorized, "missing bearer token")
				return
			}

			tokenStr := strings.TrimSpace(authHeader[7:])
			claims, err := validator.ValidateToken(tokenStr)
			if errors.Is(err, ErrKeysUnavailable) {
				writeKeysUnavailable(w)
				return
			}
			if err != nil {
				writeAuthError(w, http.StatusUnauthorized, "invalid token: "+err.Error())
				return
			}

			ctx := context.WithValue(r.Context(), claimsContextKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClaimsFromContext extracts claims from request context.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(claimsContextKey).(*Claims)
	return claims, ok && claims != nil
}

// ContextWithClaims returns a new context with the given claims attached.
// This is primarily useful for testing where you need to inject mock claims.
func ContextWithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey, claims)
}

// RequireScope creates middleware that requires specific scopes.
func RequireScope(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			if !claims.HasAnyScope(scopes...) {
				writeAuthError(w, http.StatusForbidden, "insufficient scopes")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAllScopes creates middleware that requires all specified scopes.
func RequireAllScopes(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			if !claims.HasAllScopes(scopes...) {
				writeAuthError(w, http.StatusForbidden, "insufficient scopes")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// writeKeysUnavailable answers a bearer request that could not be checked because the
// validator has no signing keys yet (auth-api unreachable since startup). 503 with
// Retry-After tells clients to retry instead of treating the session as signed out.
func writeKeysUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "5")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": "authentication temporarily unavailable, signing keys not loaded yet",
		"code":  "auth_unavailable",
	})
}

func writeAuthError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": message,
		"code":  "unauthorized",
	})
}

// ============================================================================
// Role-Based Access Control Middleware
// ============================================================================

// RequireRole creates middleware that requires at least one of the specified roles.
// Superuser role always bypasses this check.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			// Superuser bypasses all role checks
			if claims.IsSuperuser() {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.HasAnyRole(roles...) {
				writeAuthError(w, http.StatusForbidden, "insufficient role")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAdmin creates middleware that requires admin or superuser role.
func RequireAdmin() func(http.Handler) http.Handler {
	return RequireRole("admin", "superuser")
}

// ============================================================================
// Permission-Based Access Control Middleware
// ============================================================================

// RequirePermission creates middleware that requires a specific permission code.
// Superuser and platform owner roles always bypass this check.
func RequirePermission(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			// Only the platform owner bypasses permission checks. A tenant superuser is a
			// tenant-level admin and must satisfy explicit permissions like any other user.
			if claims.IsPlatformOwner {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.HasPermission(permission) {
				writePermissionError(w, http.StatusForbidden, permission)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAnyPermission creates middleware that requires at least one of the specified permissions.
// Superuser and platform owner roles always bypass this check.
func RequireAnyPermission(permissions ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			// Only the platform owner bypasses permission checks. A tenant superuser is a
			// tenant-level admin and must satisfy explicit permissions like any other user.
			if claims.IsPlatformOwner {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.HasAnyPermission(permissions...) {
				writePermissionError(w, http.StatusForbidden, strings.Join(permissions, " | "))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAllPermissions creates middleware that requires all of the specified permissions.
// Superuser and platform owner roles always bypass this check.
func RequireAllPermissions(permissions ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			// Only the platform owner bypasses permission checks. A tenant superuser is a
			// tenant-level admin and must satisfy explicit permissions like any other user.
			if claims.IsPlatformOwner {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.HasAllPermissions(permissions...) {
				writePermissionError(w, http.StatusForbidden, strings.Join(permissions, " & "))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequirePlatformOwner creates middleware that requires the user to be a platform owner
// (a user of the platform's own operating tenant). A tenant superuser is NOT a platform
// owner and must never reach platform-level pages/configs through this gate.
func RequirePlatformOwner() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			if !claims.IsPlatformOwner {
				writeAuthError(w, http.StatusForbidden, "platform owner access required")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func writePermissionError(w http.ResponseWriter, status int, required string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":    "insufficient permissions",
		"code":     "permission_denied",
		"required": required,
	})
}

// ============================================================================
// Subscription Feature Gating Middleware
// ============================================================================

// RequireFeature creates middleware that requires a specific subscription feature.
// Returns 403 Forbidden with upgrade message if feature is not enabled.
func RequireFeature(feature string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			// Platform owner, explicitly-exempt tenants, demo and service-charge tenants bypass
			// feature checks. Tenant superusers do NOT bypass — they pay for features like anyone.
			if claims.IsGatingExempt() {
				next.ServeHTTP(w, r)
				return
			}

			// Check subscription is active
			if !claims.IsSubscriptionActive() {
				writeFeatureError(w, http.StatusForbidden, "subscription_inactive", "Your subscription is not active")
				return
			}

			if !claims.HasFeature(feature) {
				writeFeatureError(w, http.StatusForbidden, "feature_not_available",
					"This feature requires an upgrade. Feature: "+feature)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAnyFeature creates middleware that requires at least one of the specified features.
func RequireAnyFeature(features ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			if claims.IsGatingExempt() {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.IsSubscriptionActive() {
				writeFeatureError(w, http.StatusForbidden, "subscription_inactive", "Your subscription is not active")
				return
			}

			if !claims.HasAnyFeature(features...) {
				writeFeatureError(w, http.StatusForbidden, "feature_not_available",
					"This feature requires an upgrade")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequirePlan creates middleware that requires at least the specified subscription plan.
func RequirePlan(plan string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			if claims.IsGatingExempt() {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.IsSubscriptionActive() {
				writeFeatureError(w, http.StatusForbidden, "subscription_inactive", "Your subscription is not active")
				return
			}

			if !claims.IsAtLeastPlan(plan) {
				writeFeatureError(w, http.StatusForbidden, "plan_upgrade_required",
					"This feature requires "+plan+" plan or higher")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireActiveSubscription creates middleware that requires an active subscription.
func RequireActiveSubscription() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}

			if claims.IsGatingExempt() {
				next.ServeHTTP(w, r)
				return
			}

			if !claims.IsSubscriptionActive() {
				writeFeatureError(w, http.StatusForbidden, "subscription_inactive",
					"Your subscription is not active. Please renew to continue.")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireActiveSubscriptionForMutations creates middleware that enforces active subscription
// only on mutation requests (POST, PUT, PATCH, DELETE). Read-only requests (GET, HEAD, OPTIONS)
// pass through unconditionally so users can still view data with an expired subscription.
// Gating-exempt tokens (platform owner, exempt tenants, service-charge, demo) always bypass;
// tenant superusers do NOT.
func RequireActiveSubscriptionForMutations() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Read-only methods always pass through
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}

			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				// No claims = unauthenticated route or middleware ordering issue; let auth middleware handle it
				next.ServeHTTP(w, r)
				return
			}

			// IsSubscriptionActive() already returns true for gating-exempt tokens (platform
			// owner, exempt tenants, service-charge, demo). Tenant superusers are not exempt.
			if claims.IsSubscriptionActive() {
				next.ServeHTTP(w, r)
				return
			}

			writeFeatureError(w, http.StatusForbidden, "subscription_inactive",
				"Your subscription is not active. Please renew to continue.")
		})
	}
}

func writeFeatureError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   message,
		"code":    code,
		"upgrade": true,
	})
}

// ============================================================================
// Canonical feature-lock gate (shared fleet-wide)
// ============================================================================

// featureUpgradeURL is the default upgrade deep-link emitted in the canonical feature-lock body.
// Services may override it once at startup via SetFeatureUpgradeURL to point at their own
// settings/billing route (the frontend routes upgrades from the catalog, so this is informational).
var featureUpgradeURL = "/settings?tab=subscription"

// SetFeatureUpgradeURL overrides the default upgrade URL used by RequireFeatureCode/
// RequireAnyFeatureCode/WriteFeatureLocked. No-op for an empty string. Call once at service init.
func SetFeatureUpgradeURL(u string) {
	if u != "" {
		featureUpgradeURL = u
	}
}

// WriteFeatureLocked writes the ONE canonical 403 feature-lock response body used across every
// service. Frontends' isSubscriptionError() discriminates on `code`. Pass an empty upgradeURL to
// use the package default (SetFeatureUpgradeURL).
func WriteFeatureLocked(w http.ResponseWriter, code, upgradeURL string) {
	if upgradeURL == "" {
		upgradeURL = featureUpgradeURL
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":             "feature_not_available",
		"error":            "feature_not_available",
		"message":          "This feature is not available on your current plan.",
		"required_feature": code,
		"upgrade":          true,
		"upgrade_url":      upgradeURL,
	})
}

// RequireFeatureCode is the canonical feature-lock middleware every service delegates to. It
// checks ONLY entitlement (claims.FeatureEnabled: exempt || HasFeature) and does NOT check
// active-subscription — that is enforced separately by RequireActiveSubscriptionForMutations*, so
// feature-gated READS still pass for expired tenants ("reads always pass"). Missing claims pass
// through (the auth middleware owns authn). Rejections use the uniform WriteFeatureLocked body.
//
// This differs from RequireFeature (which bundles an active-subscription check): use
// RequireFeatureCode for the fleet-uniform feature gate; keep RequireFeature only where you
// deliberately want feature + active-sub in one middleware.
func RequireFeatureCode(feature string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			if claims.FeatureEnabled(feature) {
				next.ServeHTTP(w, r)
				return
			}
			WriteFeatureLocked(w, feature, "")
		})
	}
}

// RequireAnyFeatureCode passes when the tenant is entitled to ANY of the given feature codes
// (exempt tenants always pass). Same feature-only semantics as RequireFeatureCode.
func RequireAnyFeatureCode(features ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			if claims.IsGatingExempt() || claims.HasAnyFeature(features...) {
				next.ServeHTTP(w, r)
				return
			}
			code := ""
			if len(features) > 0 {
				code = features[0]
			}
			WriteFeatureLocked(w, code, "")
		})
	}
}

// RequireServiceAccess blocks a request unless the tenant currently has ANY entitlement in
// serviceTag (claims.HasServiceAccess — gating-exempt tokens always pass). Unlike
// RequireActiveSubscriptionForMutations*, this applies to READS as well as writes: the gap it
// closes is that a tenant whose plan never included a whole module (e.g. a Basic-tier PowerSuite
// tenant with zero ERP features) could still reach that service's basic, ungated routes via SSO
// — feature-level gates only lock specific premium sub-features, never the module as a whole.
// Missing claims pass through (the auth middleware owns authn). 403 code "service_not_subscribed".
func RequireServiceAccess(serviceTag string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			if claims.HasServiceAccess(serviceTag) {
				next.ServeHTTP(w, r)
				return
			}
			// Inlined rather than writeFeatureError: this gate needs to echo back which
			// service_tag triggered the block so the frontend can look up the specific plan
			// that would unlock it (GET /features/catalog's serviceUnlockPlans[service_tag]) and
			// render a named "Upgrade to <plan>" card instead of a generic toast.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":       "This service is not included in your current plan.",
				"code":        "service_not_subscribed",
				"upgrade":     true,
				"service_tag": serviceTag,
			})
		})
	}
}

// RequireMinTier gates a route on the tenant's plan TIER rank (from the sub_tier claim, via
// PlanTierOrder) rather than a specific feature. Exempt tenants pass; an inactive subscription is
// blocked (403 subscription_inactive); a below-tier tenant gets 403 plan_upgrade_required.
func RequireMinTier(minTier int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "missing claims")
				return
			}
			if claims.IsGatingExempt() {
				next.ServeHTTP(w, r)
				return
			}
			if !claims.IsSubscriptionActive() {
				writeFeatureError(w, http.StatusForbidden, "subscription_inactive", "Your subscription is not active")
				return
			}
			if claims.PlanTierOrder() < minTier {
				writeFeatureError(w, http.StatusForbidden, "plan_upgrade_required", "This feature requires a higher plan tier")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireActiveSubscriptionForMutationsWithGrace is like RequireActiveSubscriptionForMutations but
// grants a post-expiry grace window (graceDays) during which an EXPIRED tenant may still mutate —
// making the pos/ordering 7-day grace uniform fleet-wide. While in grace it sets the
// X-Sub-Grace-Days-Left header so the UI can warn. Reads (GET/HEAD/OPTIONS) always pass; missing
// claims pass through; beyond grace → 403 subscription_inactive.
func RequireActiveSubscriptionForMutationsWithGrace(graceDays int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			if claims.IsSubscriptionActive() {
				next.ServeHTTP(w, r)
				return
			}
			if left, inGrace := claims.GraceDaysLeft(graceDays); inGrace {
				w.Header().Set("X-Sub-Grace-Days-Left", strconv.Itoa(left))
				next.ServeHTTP(w, r)
				return
			}
			writeFeatureError(w, http.StatusForbidden, "subscription_inactive",
				"Your subscription is not active. Please renew to continue.")
		})
	}
}

// RequireSupportFeeCurrentForMutations blocks mutations (reads always pass) once a perpetual/
// one-time-license tenant's annual support-fee cycle is overdue past its graceDays window. This
// is an axis independent of RequireActiveSubscriptionForMutationsWithGrace: a one-time license's
// SubscriptionStatus/SubscriptionExpires never reflects support-fee state at all (the license
// itself never expires — see subscriptions-api's notPerpetual()).
//
// Deliberately does its own direct now-vs-SupportFeeDueAt arithmetic rather than trusting
// SupportFeeStatus alone or copying RequireActiveSubscriptionForMutationsWithGrace's status-
// first shape — that shape has a known latent gap (subscriptions-api's expireSubscriptions job
// keeps SubscriptionStatus "ACTIVE" for the entire internal grace window before ever flipping to
// EXPIRED, so a naive status-first check effectively grants a second grace period on top of the
// first). Minting SupportFeeStatus/SupportFeeDueAt fresh at token time from the actual
// SupportFeeCycle row, then computing grace directly here, mirrors pos-api's own local gate.go
// pattern (graceStateOf) which exists specifically to avoid that same class of bug.
//
// Absent SupportFeeDueAt (no support-fee obligation at all — not a one-time-license tenant, or
// that family has no SUPPORT_* plan) always passes. Exempt/service tokens always pass.
func RequireSupportFeeCurrentForMutations(graceDays int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			claims, ok := ClaimsFromContext(r.Context())
			if !ok || claims.IsGatingExempt() || claims.IsService || claims.SupportFeeDueAt == nil {
				next.ServeHTTP(w, r)
				return
			}
			dueAt := time.Unix(*claims.SupportFeeDueAt, 0).UTC()
			now := time.Now().UTC()
			if !now.After(dueAt) {
				next.ServeHTTP(w, r) // not yet due
				return
			}
			graceEnd := dueAt.AddDate(0, 0, graceDays)
			if now.Before(graceEnd) {
				w.Header().Set("X-Support-Fee-Grace-Days-Left", strconv.Itoa(int(math.Ceil(graceEnd.Sub(now).Hours()/24))))
				next.ServeHTTP(w, r)
				return
			}
			writeFeatureError(w, http.StatusForbidden, "support_fee_overdue",
				"Your annual support fee is overdue. Renewing restores create/edit/delete access.")
		})
	}
}
