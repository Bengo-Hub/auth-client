package authclient

import (
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// ExpiresAt converts the Unix timestamp subscription expiry to *time.Time.
func (c *Claims) ExpiresAt() *time.Time {
	if c.SubscriptionExpires == nil {
		return nil
	}
	t := time.Unix(*c.SubscriptionExpires, 0).UTC()
	return &t
}

// Claims represents JWT claims from auth-service.
// Supports both user authentication (JWT) and service authentication (API Key).
// Includes subscription data for feature gating without per-request lookups.
type Claims struct {
	// Core identity
	SessionID       string   `json:"sid"`
	TenantID        string   `json:"tenant_id,omitempty"`
	TenantSlug      string   `json:"tenant_slug,omitempty"`
	Scope           []string `json:"scope,omitempty"`
	Email           string   `json:"email,omitempty"`
	IsPlatformOwner bool     `json:"is_platform_owner,omitempty"`

	// Outlet / branch context — set when a single outlet is selected at login or via select-outlet.
	// Empty for HQ/admin users who can see all outlets and use X-Outlet-ID header instead.
	OutletID      string `json:"outlet_id,omitempty"`
	OutletCode    string `json:"outlet_code,omitempty"`
	OutletUseCase string `json:"outlet_use_case,omitempty"`
	IsHQUser      bool   `json:"is_hq_user,omitempty"`
	// OutletIDs limits a management member to these outlets. Empty means no limit from this claim:
	// a manager without it stays tenant-wide, and other staff follow OutletID as before.
	OutletIDs []string `json:"outlet_ids,omitempty"`

	// RBAC - Global roles from auth-service
	Roles []string `json:"roles,omitempty"`

	// Subscription data - embedded at token issuance for zero-latency feature gating
	SubscriptionPlan     string         `json:"sub_plan,omitempty"`              // e.g., "STARTER", "GROWTH", "PROFESSIONAL"
	SubscriptionFeatures []string       `json:"subscription_features,omitempty"` // enabled feature codes (tag must match auth-api token minting + apikey.go)
	SubscriptionLimits   map[string]int `json:"sub_limits,omitempty"`            // usage limits per metric
	SubscriptionStatus   string         `json:"sub_status,omitempty"`            // "ACTIVE", "TRIAL", "EXPIRED", "CANCELLED"
	SubscriptionExpires  *int64         `json:"sub_expires,omitempty"`           // current period end as Unix timestamp
	SubscriptionTier     int            `json:"sub_tier,omitempty"`              // resolved plan tier rank (1=Starter,2=Growth,3=Professional; higher for licenses); 0 = unknown/exempt
	// ActiveProducts is the product_code of every currently-active per-product subscription
	// line (tag must match auth-api token minting) — lets the app-switcher (shared-ui-lib)
	// show only activated apps without a per-page-load network call.
	ActiveProducts []string `json:"active_products,omitempty"`
	// ActiveServiceTags is the set of service_tags (ordering/pos/inventory/treasury/logistics/
	// erp/marketflow/...) the tenant currently has ANY entitlement in (tag must match auth-api
	// token minting). Coarser than SubscriptionFeatures: it answers "is this whole module part
	// of the tenant's plan at all" — a PowerSuite tenant below the tier that unlocks its first
	// ERP feature has none of "erp" here, distinct from having zero of one specific feature
	// within a module it does have. See RequireServiceAccess / HasServiceAccess.
	ActiveServiceTags []string `json:"active_service_tags,omitempty"`
	// UserServices is the services this member gets in this tenant (auth-api access rules; tag
	// must match auth-api token minting): ["*"] for every service. Absent on older tokens or when
	// auth-api could not decide. See AllowsUserService.
	UserServices []string `json:"user_services,omitempty"`

	// AMR lists how the session was signed in (auth-api docs/developer-api.md): pwd, otp, fed, hwk,
	// totp, and mfa once a second factor was verified. Absent on tokens from before the claim existed.
	AMR []string `json:"amr,omitempty"`
	// MFAEnrollmentRequired marks an enrolment-only token: the person must set up an authenticator
	// app. It carries no roles or permissions and opens nothing outside auth-api's setup routes.
	MFAEnrollmentRequired bool `json:"mfa_enrollment_required,omitempty"`

	// Billing model and demo flags — used for subscription gate bypass
	BillingMode  string `json:"billing_mode,omitempty"`      // "service_charge" bypasses subscription gating
	IsDemo       bool   `json:"is_demo,omitempty"`           // true for demo tenant/users, bypasses subscription gating
	AllowOverage bool   `json:"sub_allow_overage,omitempty"` // tenant opted in to pay-as-you-go extra usage
	// SubscriptionExempt marks tenants explicitly exempted from subscription billing/gating by
	// the platform (configured in subscriptions-api). Exempt tenants bypass ALL subscription
	// gating (features + limits + active-subscription checks). This is a deliberate per-tenant
	// grant — NOT something an ordinary tenant superuser can self-assign.
	SubscriptionExempt bool `json:"sub_exempt,omitempty"`

	// SupportFeeStatus/SupportFeeDueAt drive RequireSupportFeeCurrentForMutations for a
	// perpetual/one-time-license tenant's annual support-fee obligation — an axis independent
	// of SubscriptionStatus/SubscriptionExpires (a one-time license's sub_status is always
	// effectively active and never expires; see notPerpetual() in subscriptions-api). Absent/nil
	// = the tenant has no support-fee obligation at all (not a one-time-license tenant, or that
	// family has no SUPPORT_* plan) — the gate always passes, same "absent = pass" convention as
	// the subscription claims above. SupportFeeDueAt is the tenant's CURRENT SupportFeeCycle's
	// due_date as a Unix timestamp; minted fresh from the actual cycle row at token time, never
	// carried forward from a prior token.
	SupportFeeStatus string `json:"support_fee_status,omitempty"` // "", "CURRENT", "OVERDUE"
	SupportFeeDueAt  *int64 `json:"support_fee_due_at,omitempty"`

	// Service account identification (for API Key auth)
	ServiceName string   `json:"service_name,omitempty"` // e.g., "ordering-service", "logistics-service"
	Permissions []string `json:"permissions,omitempty"`  // Canonical permission codes
	IsService   bool     `json:"is_service,omitempty"`   // true if this is a service account, not a user
	// IsTenantApp is set for a tenant's own App key (auth-api App type "tenant"). Such a key is a
	// service caller (IsService) but acts for its own tenant only, within its scopes; it is never a
	// trusted internal service. Use TrustedService for "an internal caller may skip this check".
	IsTenantApp bool `json:"is_tenant_app,omitempty"`

	jwt.RegisteredClaims
}

// TrustedService reports an internal service caller: a service account that is not a tenant's
// own App key. A check that lets services through (RBAC, outlet limits) should use this, not
// IsService, which a tenant's App key also has.
func (c *Claims) TrustedService() bool {
	return c != nil && c.IsService && !c.IsTenantApp
}

// ActsForAnyTenant reports a caller that may name the tenant it acts for in a header or the body:
// the signed platform-owner claim only (platform App keys carry it through the superuser role).
// Every other caller, a tenant's App key included, acts for its own tenant.
func (c *Claims) ActsForAnyTenant() bool {
	return c != nil && c.IsPlatformOwner
}

// UserID returns the user ID as UUID.
func (c *Claims) UserID() (uuid.UUID, error) {
	if c.Subject == "" {
		return uuid.Nil, jwt.ErrInvalidKey
	}
	return uuid.Parse(c.Subject)
}

// Valid implements jwt.Claims interface.
// In jwt/v5, validation is handled by the parser, so we just check basic requirements.
func (c *Claims) Valid() error {
	if c.Subject == "" {
		return jwt.ErrInvalidKey
	}
	// RegisteredClaims validation is handled by parser
	return nil
}

// TenantUUID returns the tenant ID as UUID if present.
func (c *Claims) TenantUUID() (*uuid.UUID, error) {
	if c.TenantID == "" {
		return nil, nil
	}
	id, err := uuid.Parse(c.TenantID)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// GetTenantSlug returns the tenant slug from claims, or empty string if not present.
func (c *Claims) GetTenantSlug() string {
	return c.TenantSlug
}

// GetOutletID returns the outlet ID from claims, or empty string if not set.
// HQ/admin users may have an empty OutletID; they use X-Outlet-ID header for drill-down.
func (c *Claims) GetOutletID() string {
	return c.OutletID
}

// CanAccessAllOutlets returns true when the user is not scoped to a single outlet.
// Platform owners, tenant admins, and is_hq_user users can access data across all outlets.
func (c *Claims) CanAccessAllOutlets() bool {
	if c.OutletRestricted() {
		return false
	}
	return c.IsPlatformOwner || c.IsAdmin() || c.IsHQUser
}

// OutletRestricted reports a member limited to the outlets in OutletIDs. It outranks every "this role
// sees all outlets" rule a service keeps, so services check it first. Platform owners and tenant
// admins are always tenant-wide.
func (c *Claims) OutletRestricted() bool {
	return len(c.OutletIDs) > 0 && !c.IsPlatformOwner && !c.IsAdmin()
}

// AllowsOutlet reports whether a restricted member may work in outletID. Anyone not restricted gets
// true here: their own service rules still apply.
func (c *Claims) AllowsOutlet(outletID string) bool {
	if !c.OutletRestricted() {
		return true
	}
	for _, id := range c.OutletIDs {
		if strings.EqualFold(id, outletID) {
			return true
		}
	}
	return false
}

// RestrictedHomeOutlet is where a restricted member works when a request names no outlet: the token's
// outlet when allowed, else the first assigned. Empty when not restricted.
func (c *Claims) RestrictedHomeOutlet() string {
	if !c.OutletRestricted() {
		return ""
	}
	if c.OutletID != "" && c.AllowsOutlet(c.OutletID) {
		return c.OutletID
	}
	return c.OutletIDs[0]
}

// HasScope checks if the token has a specific scope.
func (c *Claims) HasScope(scope string) bool {
	for _, s := range c.Scope {
		if s == scope {
			return true
		}
	}
	return false
}

// HasAnyScope checks if the token has any of the provided scopes.
func (c *Claims) HasAnyScope(scopes ...string) bool {
	for _, required := range scopes {
		if c.HasScope(required) {
			return true
		}
	}
	return false
}

// HasAllScopes checks if the token has all of the provided scopes.
func (c *Claims) HasAllScopes(scopes ...string) bool {
	for _, required := range scopes {
		if !c.HasScope(required) {
			return false
		}
	}
	return true
}

// ============================================================================
// Permission Helpers
// ============================================================================

// HasPermission checks if the token has a specific permission code.
func (c *Claims) HasPermission(permission string) bool {
	for _, p := range c.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

// HasAnyPermission checks if the token has any of the provided permission codes.
func (c *Claims) HasAnyPermission(permissions ...string) bool {
	for _, required := range permissions {
		if c.HasPermission(required) {
			return true
		}
	}
	return false
}

// HasAllPermissions checks if the token has all of the provided permission codes.
func (c *Claims) HasAllPermissions(permissions ...string) bool {
	for _, required := range permissions {
		if !c.HasPermission(required) {
			return false
		}
	}
	return true
}

// ============================================================================
// RBAC Role Helpers
// ============================================================================

// HasRole checks if the token has a specific role.
// HasMFA reports whether the session proved a second factor (amr contains "mfa"). A token without
// amr has not.
func (c *Claims) HasMFA() bool {
	if c == nil {
		return false
	}
	for _, m := range c.AMR {
		if m == "mfa" {
			return true
		}
	}
	return false
}

func (c *Claims) HasRole(role string) bool {
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// HasAnyRole checks if the token has any of the provided roles.
func (c *Claims) HasAnyRole(roles ...string) bool {
	for _, required := range roles {
		if c.HasRole(required) {
			return true
		}
	}
	return false
}

// IsSuperuser checks if the token has the superuser role (bypasses all RBAC).
func (c *Claims) IsSuperuser() bool {
	return c.HasRole("superuser")
}

// IsAdmin checks if the token has the admin role.
func (c *Claims) IsAdmin() bool {
	return c.HasRole("admin") || c.IsSuperuser()
}

// ============================================================================
// Subscription Feature Helpers
// ============================================================================

// HasFeature checks if the subscription includes a specific feature.
func (c *Claims) HasFeature(feature string) bool {
	for _, f := range c.SubscriptionFeatures {
		if f == feature {
			return true
		}
	}
	return false
}

// HasAnyFeature checks if the subscription includes any of the provided features.
func (c *Claims) HasAnyFeature(features ...string) bool {
	for _, required := range features {
		if c.HasFeature(required) {
			return true
		}
	}
	return false
}

// HasAllFeatures checks if the subscription includes all of the provided features.
func (c *Claims) HasAllFeatures(features ...string) bool {
	for _, required := range features {
		if !c.HasFeature(required) {
			return false
		}
	}
	return true
}

// HasActiveProduct checks if the tenant has an active per-product subscription for the given
// product code. Exempt tenants (platform owner, explicitly-exempt, service-charge, demo) always
// pass, mirroring FeatureEnabled's pattern. Use this to gate product-specific purchase/top-up
// flows (e.g. eTIMS API token wallet) on actual product activation rather than just "logged in".
func (c *Claims) HasActiveProduct(code string) bool {
	if c.IsGatingExempt() {
		return true
	}
	for _, p := range c.ActiveProducts {
		if p == code {
			return true
		}
	}
	return false
}

// HasServiceAccess reports whether the tenant currently has ANY entitlement in the given
// service_tag (ordering/pos/inventory/treasury/logistics/erp/marketflow/...) — i.e. whether the
// whole module is part of the tenant's plan at all, not whether one specific feature within it
// is unlocked. Gating-exempt tokens (platform owner, explicitly-exempt tenant, service-charge,
// demo) always pass, mirroring HasActiveProduct/FeatureEnabled.
//
// Service accounts (API-key auth, IsService) also always pass: auth-api's API-key validation
// response does not carry ActiveServiceTags (or SubscriptionFeatures) today, so an S2S caller's
// claims here are never populated regardless of the calling tenant's real entitlement — the same
// ambiguity IsSubscriptionActive() already resolves by defaulting to true for an unset
// SubscriptionStatus. Re-deriving module access from an always-empty claim would silently break
// every existing S2S integration rather than close a real gap: the leak this middleware targets
// is a browser-facing SSO user reaching an unentitled module directly, not internal service
// calls, which already went through their own caller-side checks before dialing out.
func (c *Claims) HasServiceAccess(serviceTag string) bool {
	if c.IsGatingExempt() || c.IsService {
		return true
	}
	for _, t := range c.ActiveServiceTags {
		if t == serviceTag {
			return true
		}
	}
	return false
}

// GetLimit returns the usage limit for a metric. Returns 0 if not set (unlimited or N/A).
func (c *Claims) GetLimit(metric string) int {
	if c.SubscriptionLimits == nil {
		return 0
	}
	return c.SubscriptionLimits[metric]
}

// IsGatingExempt reports whether this token bypasses ALL subscription gating
// (feature locks AND limit enforcement). ONLY the platform owner (the platform's own
// operating/demo tenant), tenants explicitly marked subscription-exempt by the platform,
// and service-charge (pay-per-transaction) tenants are exempt.
//
// A tenant superuser is NOT exempt: superuser is a tenant-level admin role and must never
// bypass subscription gating — otherwise any tenant admin could unlock paid features for free.
// Every subscription gate path funnels through this single helper.
func (c *Claims) IsGatingExempt() bool {
	return c.IsPlatformOwner || c.IsDemo || c.BillingMode == "service_charge" || c.SubscriptionExempt
}

// OverageEnabled reports whether the tenant has opted in to pay-as-you-go extra usage.
func (c *Claims) OverageEnabled() bool {
	return c.AllowOverage
}

// overageEligibleLimitKeys is the canonical set of metered throughput plan-limit keys
// that support pay-as-you-go overage. It mirrors subscription-service's billing
// overage-eligibility registry. Structural caps (max_outlets, max_devices, max_cashiers,
// max_tables, max_riders, inventory_max_*, max_wallets, max_currencies, max_admins,
// max_staff, max_suppliers) are intentionally absent — they hard-block and require upgrade.
var overageEligibleLimitKeys = map[string]struct{}{
	"max_orders_per_day":             {},
	"max_transactions_per_month":     {},
	"api_calls_per_month":            {},
	"sms_notifications_per_day":      {},
	"email_notifications_per_day":    {},
	"webhook_calls_per_day":          {},
	"live_tracking_requests_per_day": {},
	"routing_requests_per_day":       {},
}

// IsOverageEligibleLimit reports whether a plan-limit key is a metered throughput limit
// that may be exceeded via pay-as-you-go overage (vs a structural cap that hard-blocks).
func IsOverageEligibleLimit(limitKey string) bool {
	_, ok := overageEligibleLimitKeys[limitKey]
	return ok
}

// IsSubscriptionActive checks if the subscription is currently active.
// Gating-exempt tokens (platform owner, explicitly-exempt tenants, service-charge, demo)
// always count as active.
func (c *Claims) IsSubscriptionActive() bool {
	if c.IsGatingExempt() {
		return true
	}
	switch c.SubscriptionStatus {
	case "ACTIVE", "TRIAL":
		return true
	case "EXPIRED", "CANCELLED", "SUSPENDED":
		return false
	default:
		// If no subscription status, assume active (free tier or legacy)
		return true
	}
}

// IsTrialSubscription checks if the subscription is in trial period.
func (c *Claims) IsTrialSubscription() bool {
	return c.SubscriptionStatus == "TRIAL"
}

// ============================================================================
// Plan Tier Helpers
// ============================================================================

// PlanTier returns a tier rank derived from the plan NAME string. Legacy/brittle: it only
// recognizes STARTER/GROWTH/PROFESSIONAL/ENTERPRISE (and FREE/BASIC/PRO aliases) and returns 0
// for real plan codes like POWERSUITE_GROWTH / ERP_STARTER_ONE_TIME. Prefer PlanTierOrder().
func (c *Claims) PlanTier() int {
	switch c.SubscriptionPlan {
	case "STARTER", "FREE":
		return 1
	case "GROWTH", "BASIC":
		return 2
	case "PROFESSIONAL", "PRO":
		return 3
	case "ENTERPRISE":
		return 4
	default:
		return 0 // Unknown plan
	}
}

// PlanTierOrder returns the tenant's real plan tier rank. It prefers the sub_tier claim
// (the resolved plan's tier_order minted by auth-api from subscriptions-api) and falls back to
// the legacy name-based PlanTier() for tokens minted before sub_tier existed. This is the
// authoritative tier accessor — use it (not PlanTier) for tier comparisons.
func (c *Claims) PlanTierOrder() int {
	if c.SubscriptionTier > 0 {
		return c.SubscriptionTier
	}
	return c.PlanTier()
}

// IsAtLeastPlan checks if the subscription tier is at least that of the specified plan.
// The tenant side uses the real PlanTierOrder(); the required side still maps the plan NAME
// via PlanTier(), so pass a tier NAME (STARTER/GROWTH/PROFESSIONAL/ENTERPRISE), not a plan code.
func (c *Claims) IsAtLeastPlan(plan string) bool {
	requiredTier := (&Claims{SubscriptionPlan: plan}).PlanTier()
	return c.PlanTierOrder() >= requiredTier
}

// FeatureEnabled is the single canonical feature-lock decision shared by RequireFeatureCode and
// every per-service gate: exempt tenants always pass; otherwise the feature code must be present
// in the subscription's feature set. It deliberately does NOT check active-subscription — that is
// a separate concern (RequireActiveSubscriptionForMutations*), so feature-gated reads still work.
func (c *Claims) FeatureEnabled(code string) bool {
	return c.IsGatingExempt() || c.HasFeature(code)
}

// GraceDaysLeft reports the whole days of post-expiry grace remaining and whether the tenant is
// currently within the grace window. Grace applies ONLY to an EXPIRED subscription with a known
// period end (sub_expires): the window is sub_expires + graceDays. CANCELLED/SUSPENDED get no
// grace (deliberate stop), and exempt/active tenants are never "in grace". Mirrors the pos/ordering
// 7-day grace, now available fleet-wide.
func (c *Claims) GraceDaysLeft(graceDays int) (int, bool) {
	if c.IsGatingExempt() || graceDays <= 0 || c.SubscriptionStatus != "EXPIRED" || c.SubscriptionExpires == nil {
		return 0, false
	}
	graceEnd := *c.SubscriptionExpires + int64(graceDays)*86400
	now := time.Now().Unix()
	if now >= graceEnd {
		return 0, false
	}
	left := int((graceEnd - now + 86399) / 86400) // ceil to whole days
	return left, true
}
