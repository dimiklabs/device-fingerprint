package fingerprint

import (
	"encoding/json"
	"time"
)

// Meta holds collection timing metadata sent by the client.
type Meta struct {
	CollectedAt          string `json:"collectedAt"          validate:"required"`
	CollectionDurationMs int    `json:"collectionDurationMs"`
	SchemaVersion        int    `json:"schemaVersion"        validate:"required,min=1"`
}

// MathFP holds floating-point edge-case results that vary across JS engine builds.
type MathFP struct {
	Sin1        float64 `json:"sin1"`
	Cos1        float64 `json:"cos1"`
	Tan1        float64 `json:"tan1"`
	Atan2       float64 `json:"atan2"`
	Exp1        float64 `json:"exp1"`
	Log1        float64 `json:"log1"`
	Sqrt2       float64 `json:"sqrt2"`
	ToFixed     string  `json:"toFixed"`
	ToPrecision string  `json:"toPrecision"`
}

// StableSignals are low-entropy, OS/hardware-level signals that rarely change
// between browser minor-version updates. They form the durable "skeleton" identity.
type StableSignals struct {
	Platform            *string  `json:"platform"`
	HardwareConcurrency *int     `json:"hardwareConcurrency"`
	DeviceMemory        *float64 `json:"deviceMemory"`
	MaxTouchPoints      *int     `json:"maxTouchPoints"`
	ColorDepth          *int     `json:"colorDepth"`
	PixelDepth          *int     `json:"pixelDepth"`
	ScreenWidth         *int     `json:"screenWidth"`
	ScreenHeight        *int     `json:"screenHeight"`
	ScreenAvailWidth    *int     `json:"screenAvailWidth"`
	ScreenAvailHeight   *int     `json:"screenAvailHeight"`
	DevicePixelRatio    *float64 `json:"devicePixelRatio"`
	Timezone            *string  `json:"timezone"`
	Language            *string  `json:"language"`
	Languages           []string `json:"languages"`
	PdfViewerEnabled    *bool    `json:"pdfViewerEnabled"`
	CookieEnabled       *bool    `json:"cookieEnabled"`
	WebGLVendor         *string  `json:"webglVendor"`
	MathFP              *MathFP  `json:"mathFP"`
}

// VolatileSignals are higher-entropy signals expected to drift on browser/OS updates.
// We use json.RawMessage for nested objects we store as-is without needing to decode.
type VolatileSignals struct {
	UserAgent       *string         `json:"userAgent"`
	UserAgentData   json.RawMessage `json:"userAgentData"`
	Plugins         json.RawMessage `json:"plugins"`
	MimeTypesLength *int            `json:"mimeTypesLength"`
	DoNotTrack      *string         `json:"doNotTrack"`
	Webdriver       *bool           `json:"webdriver"`
	OrientationType *string         `json:"orientationType"`
	IsExtended      *bool           `json:"isExtended"`
	OuterWidth      *int            `json:"outerWidth"`
	InnerWidth      *int            `json:"innerWidth"`
	OuterHeight     *int            `json:"outerHeight"`
	InnerHeight     *int            `json:"innerHeight"`
	Locale          json.RawMessage `json:"locale"`
	Storage         json.RawMessage `json:"storage"`
	Network         json.RawMessage `json:"network"`
	Battery         json.RawMessage `json:"battery"`
	Behavioral      json.RawMessage `json:"behavioral"`
}

// GraphicsInfo holds GPU and rendering fingerprints.
// WebGLRenderer is HIGH ENTROPY — it exposes GPU make/model. Flag for compliance.
type GraphicsInfo struct {
	CanvasHash      *string  `json:"canvasHash"`
	WebGLVendor     *string  `json:"webglVendor"`
	WebGLRenderer   *string  `json:"webglRenderer"` // HIGH ENTROPY — GPU make/model
	WebGLVersion    *string  `json:"webglVersion"`
	WebGLExtensions []string `json:"webglExtensions"`
	AudioHash       *string  `json:"audioHash"`
}

// FontInfo holds the font detection result.
type FontInfo struct {
	Detected []string `json:"detected"`
	ProbeMs  int      `json:"probeMs"`
}

// NetworkInfo holds network connection characteristics.
type NetworkInfo struct {
	EffectiveType *string  `json:"effectiveType"`
	Downlink      *float64 `json:"downlink"`
	RTT           *int     `json:"rtt"`
	SaveData      *bool    `json:"saveData"`
	Type          *string  `json:"type"`
}

// AntiTamperInfo holds bot / automation detection signals.
type AntiTamperInfo struct {
	Flags []string `json:"flags"`
	Score int      `json:"score"`
}

// Payload is the full fingerprint payload received from the client collector.
type Payload struct {
	Meta         Meta            `json:"meta"         validate:"required"`
	StableHash   string          `json:"stableHash"   validate:"required,len=64"`
	VolatileHash string          `json:"volatileHash" validate:"required,len=64"`
	Stable       StableSignals   `json:"stable"`
	Volatile     VolatileSignals `json:"volatile"`
	Graphics     GraphicsInfo    `json:"graphics"`
	Fonts        FontInfo        `json:"fonts"`
	Network      *NetworkInfo    `json:"network"`
	AntiTamper   AntiTamperInfo  `json:"antiTamper"`
	Raw          json.RawMessage `json:"raw"`
}

// Record wraps the client payload with server-derived metadata for storage and scoring.
type Record struct {
	Payload            *Payload
	SessionID          string
	ServerStableHash   string
	ServerVolatileHash string
	// HashMismatch is true when client-computed hashes differ from server recomputation.
	// Mismatch is itself a risk signal — it may indicate payload tampering.
	HashMismatch bool
	ReceivedAt   time.Time
}

// LookupResult holds Redis-derived context used by the scoring function.
type LookupResult struct {
	// SessionCount is the number of distinct session IDs associated with this
	// stableHash that were active within the last WindowSecs seconds.
	SessionCount int
	WindowSecs   int

	// DistinctVolatileHashes is the count of distinct volatile hashes observed
	// for this stableHash within the last VolatileWindowSecs seconds.
	DistinctVolatileHashes int
	VolatileWindowSecs     int
}

// ProcessResult is returned by the API endpoint.
type ProcessResult struct {
	ServerStableHash   string      `json:"serverStableHash"`
	ServerVolatileHash string      `json:"serverVolatileHash"`
	HashMismatch       bool        `json:"hashMismatch"`
	Risk               ScoreResult `json:"risk"`
	// FPToken is a short-lived HMAC-signed token the client stores in sessionStorage
	// and sends as X-FP-Token on subsequent API calls. It binds the stableHash to
	// this specific session so a copied hash alone cannot be replayed.
	FPToken string `json:"fpToken"`
}
