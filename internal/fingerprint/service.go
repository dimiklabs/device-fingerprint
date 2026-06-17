package fingerprint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Service implements fingerprint processing. It has no dependency on Gin or
// any HTTP framework — all framework coupling lives in the handler.
type Service struct {
	repo        Repository
	tokenSecret []byte // HMAC key for fingerprint token signing
}

// NewService constructs the service. tokenSecret must be a random secret of at
// least 32 bytes (e.g. from os.Getenv("FP_TOKEN_SECRET") decoded from hex/base64).
// Panics if the secret is shorter than 16 bytes to prevent accidental weak secrets.
func NewService(repo Repository, tokenSecret []byte) *Service {
	if len(tokenSecret) < 16 {
		panic("fingerprint: FP_TOKEN_SECRET must be at least 16 bytes")
	}
	return &Service{repo: repo, tokenSecret: tokenSecret}
}

// IssueToken generates a short-lived signed token for the given session.
// The token binds a stableHash to a sessionID so that subsequent API calls
// can prove the request originates from the same device that was fingerprinted,
// rather than from someone who merely copied the hash out of network traffic.
func (s *Service) IssueToken(stableHash, sessionID string) (string, error) {
	return issueToken(stableHash, sessionID, s.tokenSecret)
}

// VerifyFPToken validates a token and returns its claims.
// Returns an error if the signature is invalid, the token is expired,
// or the session ID does not match the one the token was issued for.
func (s *Service) VerifyFPToken(token, sessionID string) (*fpTokenClaims, error) {
	return verifyToken(token, sessionID, s.tokenSecret)
}

// Process validates, re-hashes, persists, and scores a fingerprint payload.
func (s *Service) Process(ctx context.Context, sessionID string, p *Payload) (*ProcessResult, error) {
	serverStable, err := computeStableHash(p)
	if err != nil {
		return nil, fmt.Errorf("compute stable hash: %w", err)
	}

	serverVolatile, err := computeVolatileHash(p)
	if err != nil {
		return nil, fmt.Errorf("compute volatile hash: %w", err)
	}

	// Mismatch between client-claimed and server-derived hashes is itself a risk
	// signal. Common causes: JS/Go JSON serialisation differences (false positive)
	// or a client that computed a fake hash before mutating the payload (true positive).
	hashMismatch := serverStable != p.StableHash || serverVolatile != p.VolatileHash

	rec := &Record{
		Payload:            p,
		SessionID:          sessionID,
		ServerStableHash:   serverStable,
		ServerVolatileHash: serverVolatile,
		HashMismatch:       hashMismatch,
		ReceivedAt:         time.Now().UTC(),
	}

	lookup, err := s.repo.Store(ctx, rec)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}

	risk := Score(rec, lookup)

	// Issue a signed token so the client can prove device identity on subsequent
	// requests without re-submitting the full payload. The token embeds the
	// stableHash and sessionID; it cannot be forged without the server secret.
	fpToken, err := s.IssueToken(serverStable, sessionID)
	if err != nil {
		return nil, fmt.Errorf("issue fp token: %w", err)
	}

	return &ProcessResult{
		ServerStableHash:   serverStable,
		ServerVolatileHash: serverVolatile,
		HashMismatch:       hashMismatch,
		Risk:               risk,
		FPToken:            fpToken,
	}, nil
}

// stableHashInput mirrors the JS buildStableInput() object.
// Field order MUST match the JS insertion order so that json.Marshal produces
// the same byte sequence as JSON.stringify (both use definition/insertion order).
// If this struct is reordered the server hash will diverge from the client hash.
type stableHashInput struct {
	Platform            *string  `json:"platform"`
	HardwareConcurrency *int     `json:"hardwareConcurrency"`
	DeviceMemory        *float64 `json:"deviceMemory"`
	MaxTouchPoints      *int     `json:"maxTouchPoints"`
	ColorDepth          *int     `json:"colorDepth"`
	PixelDepth          *int     `json:"pixelDepth"`
	ScreenWidth         *int     `json:"screenWidth"`
	ScreenHeight        *int     `json:"screenHeight"`
	Timezone            *string  `json:"timezone"`
	Language            *string  `json:"language"`
	Languages           []string `json:"languages"`
	PdfViewerEnabled    *bool    `json:"pdfViewerEnabled"`
}

// computeStableHash replicates the JS stableHash computation from the stable
// signals in the payload. An exact match is not guaranteed due to subtle
// differences between JS JSON.stringify and Go json.Marshal (e.g. undefined vs
// null, number formatting). Treat a mismatch as a weak signal, not definitive proof.
func computeStableHash(p *Payload) (string, error) {
	s := p.Stable
	input := stableHashInput{
		Platform:            s.Platform,
		HardwareConcurrency: s.HardwareConcurrency,
		DeviceMemory:        s.DeviceMemory,
		MaxTouchPoints:      s.MaxTouchPoints,
		ColorDepth:          s.ColorDepth,
		PixelDepth:          s.PixelDepth,
		ScreenWidth:         s.ScreenWidth,
		ScreenHeight:        s.ScreenHeight,
		Timezone:            s.Timezone,
		Language:            s.Language,
		Languages:           s.Languages,
		PdfViewerEnabled:    s.PdfViewerEnabled,
	}
	return hashJSON(input)
}

// volatileHashInput mirrors the JS volatile hash computation:
//
//	sha256hex(JSON.stringify({ graphics, volatile: volatile_, antiTamper }))
type volatileHashInput struct {
	Graphics   GraphicsInfo    `json:"graphics"`
	Volatile   VolatileSignals `json:"volatile"`
	AntiTamper AntiTamperInfo  `json:"antiTamper"`
}

func computeVolatileHash(p *Payload) (string, error) {
	return hashJSON(volatileHashInput{
		Graphics:   p.Graphics,
		Volatile:   p.Volatile,
		AntiTamper: p.AntiTamper,
	})
}

func hashJSON(v any) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
