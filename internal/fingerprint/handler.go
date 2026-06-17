package fingerprint

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
)

// Handler wires the fingerprint service into Gin routes.
// All Gin types are contained here; the service layer has no framework dependency.
type Handler struct {
	service  *Service
	validate *validator.Validate
}

func NewHandler(svc *Service) *Handler {
	return &Handler{
		service:  svc,
		validate: validator.New(),
	}
}

// Register attaches the fingerprint routes to the provided router group.
// Expects to be mounted at the /api/v1 prefix, e.g.:
//
//	v1 := router.Group("/api/v1")
//	fingerprintHandler.Register(v1)
func (h *Handler) Register(rg gin.IRouter) {
	rg.POST("/fingerprint", h.submit)
}

func (h *Handler) submit(c *gin.Context) {
	var p Payload
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON: " + err.Error()})
		return
	}

	if err := h.validate.Struct(p); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}

	// Derive session identity from the authenticated credential, not from any request
	// header. Headers (including custom ones like X-Session-ID) are visible in
	// DevTools and can be copied verbatim into a curl command by anyone with
	// browser access — which makes header-based session binding circular: the attacker
	// copies X-Session-ID alongside X-FP-Token and both replay together.
	//
	// In production: your JWT/session auth middleware must run before this handler
	// and call c.Set("sessionID", <jti or userID>) after verifying the credential.
	// The fpToken is then bound to a value the client never sent as a raw header.
	sessionID := c.GetString("sessionID")
	if sessionID == "" {
		// Pre-login fingerprint (login page, guest checkout).
		// Bind to the stable hash so the token is still scoped to this device,
		// but treat it as lower-trust until re-fingerprinted after authentication.
		sessionID = "anon:" + p.StableHash[:16]
	}

	result, err := h.service.Process(c.Request.Context(), sessionID, &p)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "fingerprint processing failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "processing failed"})
		return
	}

	status := http.StatusOK
	// Optionally surface a 202 Accepted when the risk score is high enough that
	// the caller should apply a step-up challenge, while still returning the score.
	if result.Risk.Score >= 80 {
		status = http.StatusAccepted
	}

	c.JSON(status, result)
}
