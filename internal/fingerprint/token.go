package fingerprint

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// fpTokenTTL is how long a fingerprint token stays valid.
// Set short enough to limit replay window, long enough not to break normal sessions.
// High-risk operations (large transfers, account changes) should require a fresh
// fingerprint collection rather than relying on a token this old.
const fpTokenTTL = 8 * time.Hour

// fpTokenClaims is the payload embedded in the signed fingerprint token.
type fpTokenClaims struct {
	Hash string `json:"h"` // serverStableHash
	Sid  string `json:"s"` // sessionID the token was issued for
	Exp  int64  `json:"e"` // unix timestamp expiry
}

// issueToken creates a short-lived HMAC-signed fingerprint token.
//
// Format: base64url(json(claims)) + "." + base64url(hmac-sha256(encoded, secret))
//
// The token binds a stableHash to a specific session. Copying the raw
// X-FP-Stable header from network traffic is useless without this token
// because the attacker would need the server secret to forge a valid signature,
// and even a stolen token only works for the session it was issued for.
func issueToken(stableHash, sessionID string, secret []byte) (string, error) {
	claims := fpTokenClaims{
		Hash: stableHash,
		Sid:  sessionID,
		Exp:  time.Now().Add(fpTokenTTL).Unix(),
	}
	data, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(data)
	sig := sign(encoded, secret)
	return encoded + "." + sig, nil
}

// verifyToken validates the token signature, expiry, and session binding.
// Returns the embedded claims on success, or a descriptive error on any failure.
func verifyToken(token, sessionID string, secret []byte) (*fpTokenClaims, error) {
	dot := strings.LastIndex(token, ".")
	if dot < 0 {
		return nil, errors.New("fp token: malformed (missing signature separator)")
	}
	encoded, gotSig := token[:dot], token[dot+1:]

	// Constant-time comparison to resist timing attacks on the signature.
	if !hmac.Equal([]byte(gotSig), []byte(sign(encoded, secret))) {
		return nil, errors.New("fp token: invalid signature")
	}

	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("fp token: malformed payload")
	}
	var claims fpTokenClaims
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, errors.New("fp token: invalid payload")
	}
	if time.Now().Unix() > claims.Exp {
		return nil, errors.New("fp token: expired — re-collect fingerprint")
	}
	// Session binding: a token copied from another session is rejected here.
	if claims.Sid != sessionID {
		return nil, errors.New("fp token: session mismatch")
	}
	return &claims, nil
}

func sign(payload string, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
