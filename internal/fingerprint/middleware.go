package fingerprint

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Context keys set by the middleware for downstream handlers.
const (
	CtxFPStableHash = "fp.stableHash" // verified stableHash, present only on successful verification
	CtxFPMissing    = "fp.missing"    // true when X-FP-Token header was absent
	CtxFPRisk       = "fp.risk"       // non-empty string describing why verification was soft-rejected
)

// FPTokenMiddleware verifies the X-FP-Token header issued by POST /api/v1/fingerprint.
//
// Three outcomes:
//
//  1. Token valid     → sets CtxFPStableHash in context; calls Next().
//  2. Token absent    → sets CtxFPMissing=true; calls Next() with a risk note.
//     Downstream handlers decide whether to hard-block or just score higher.
//  3. Token present but invalid (bad sig, expired, or session mismatch) → 403.
//     The session ID in the token is bound to the server-side auth credential
//     (set by the auth middleware from the JWT/cookie), NOT to any request header.
//     Copying X-FP-Token without the matching auth credential is rejected here.
//     Copying both the auth credential AND X-FP-Token is still possible (full session
//     hijack), but that problem is owned by the auth layer (HttpOnly cookies, short-
//     lived JWTs), not by the fingerprint system.
//
// How to use:
//
//	// Soft enforcement — flag missing token but don't block (e.g., public endpoints)
//	r.GET("/api/v1/balance", fpHandler.SoftFPMiddleware(), balanceHandler)
//
//	// Hard enforcement — require a valid token (e.g., high-value transactions)
//	r.POST("/api/v1/transfer", fpHandler.HardFPMiddleware(), transferHandler)
func (h *Handler) SoftFPMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("X-FP-Token")
		if token == "" {
			// No token — may be a bot, a curl client, or a legitimate first request.
			// Log as a risk signal; do not block.
			c.Set(CtxFPMissing, true)
			c.Set(CtxFPRisk, "fp_token_absent")
			c.Next()
			return
		}
		h.verifyAndSet(c)
	}
}

// HardFPMiddleware requires a valid X-FP-Token. Absent or invalid tokens are
// rejected with 403. Use on high-risk endpoints (transfers, credential changes).
func (h *Handler) HardFPMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("X-FP-Token")
		if token == "" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "device fingerprint token required",
				"code":  "FP_TOKEN_REQUIRED",
				"hint":  "POST /api/v1/fingerprint first, then include X-FP-Token in this request",
			})
			return
		}
		h.verifyAndSet(c)
	}
}

// verifyAndSet validates the token and populates context keys. Aborts on failure.
//
// The session ID used for verification MUST come from the auth middleware context
// (c.GetString("sessionID")), NOT from any request header. If the session came from
// a header, an attacker who copied X-FP-Token from DevTools would also copy that
// header and replay both together — the binding would be meaningless.
func (h *Handler) verifyAndSet(c *gin.Context) {
	token := c.GetHeader("X-FP-Token")

	// Auth middleware (JWT/session) must run before FP middleware and set "sessionID".
	// If absent here it means FP middleware was mounted without the auth middleware,
	// which is a wiring mistake — fall through and let the token verification fail.
	sessionID := c.GetString("sessionID")

	claims, err := h.service.VerifyFPToken(token, sessionID)
	if err != nil {
		// Token present but invalid: bad signature, expired, or session mismatch.
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": err.Error(),
			"code":  "FP_TOKEN_INVALID",
		})
		return
	}

	c.Set(CtxFPStableHash, claims.Hash)
	c.Next()
}
