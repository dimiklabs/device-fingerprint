package main

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/bkash/merchant-portal/internal/fingerprint"
)

func main() {
	// ── Config from environment ───────────────────────────────────────────────
	addr := envOr("ADDR", ":8080")
	redisURL := envOr("REDIS_URL", "redis://localhost:6379/0")
	staticDir := envOr("STATIC_DIR", ".") // directory containing index.html + fingerprint.js

	// FP_TOKEN_SECRET: hex-encoded random bytes used to sign fingerprint tokens.
	// Generate a strong secret: openssl rand -hex 32
	// The zero-value default below is intentionally weak — set this in production.
	fpSecretHex := envOr("FP_TOKEN_SECRET", "0000000000000000000000000000000000000000000000000000000000000000")
	fpSecret, err := hex.DecodeString(fpSecretHex)
	if err != nil || len(fpSecret) < 16 {
		slog.Error("FP_TOKEN_SECRET must be a valid hex string of at least 32 hex chars (16 bytes)")
		os.Exit(1)
	}
	if fpSecretHex == "0000000000000000000000000000000000000000000000000000000000000000" {
		slog.Warn("FP_TOKEN_SECRET is the insecure default — set a random secret before deploying")
	}

	// ── Redis ─────────────────────────────────────────────────────────────────
	redisOpts, err := redis.ParseURL(redisURL)
	if err != nil {
		slog.Error("invalid REDIS_URL", "error", err)
		os.Exit(1)
	}
	redisClient := redis.NewClient(redisOpts)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := redisClient.Ping(ctx).Err(); err != nil {
		slog.Error("redis unreachable", "url", redisURL, "error", err)
		os.Exit(1)
	}
	slog.Info("redis connected", "url", redisURL)

	// ── Dependency wiring ─────────────────────────────────────────────────────
	repo := fingerprint.NewRedisRepository(redisClient)
	svc := fingerprint.NewService(repo, fpSecret)
	handler := fingerprint.NewHandler(svc)

	// ── Router ────────────────────────────────────────────────────────────────
	r := gin.Default()

	v1 := r.Group("/api/v1")

	// Demo-only: simulate what a real JWT/session auth middleware would do.
	// In production, replace this block with your actual auth middleware that
	// parses the JWT (or reads the HttpOnly session cookie) and calls:
	//   c.Set("sessionID", claims.JTI)   // or sub, userID, etc.
	v1.Use(func(c *gin.Context) {
		c.Set("sessionID", "demo-user-001")
		c.Next()
	})

	handler.Register(v1)

	// Balance endpoint — soft FP enforcement: missing token is flagged but allowed.
	// The handler can read fingerprint context via fingerprint.CtxFPStableHash,
	// fingerprint.CtxFPMissing, and fingerprint.CtxFPRisk.
	v1.GET("/balance", handler.SoftFPMiddleware(), func(c *gin.Context) {
		stableHash, _ := c.Get(fingerprint.CtxFPStableHash)
		missing, _ := c.Get(fingerprint.CtxFPMissing)
		risk, _ := c.Get(fingerprint.CtxFPRisk)

		c.JSON(http.StatusOK, gin.H{
			"balance":  "12,450.00",
			"currency": "BDT",
			"account":  "demo-user-001",
			"fp": gin.H{
				"verified":   stableHash != nil,
				"stableHash": stableHash,
				"missing":    missing == true,
				"risk":       risk,
			},
		})
	})

	// Serve the demo frontend.
	// fingerprint.js uses SubtleCrypto which requires HTTPS or localhost.
	r.StaticFile("/", staticDir+"/index.html")
	r.StaticFile("/fingerprint.js", staticDir+"/fingerprint.js")

	// ── Start ─────────────────────────────────────────────────────────────────
	srv := &http.Server{
		Addr:         addr,
		Handler:      r,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	slog.Info("server starting", "addr", addr)
	slog.Info("demo frontend", "url", "http://localhost"+addr)

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("server error", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
