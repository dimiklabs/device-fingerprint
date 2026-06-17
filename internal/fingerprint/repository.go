package fingerprint

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	sessionTTL  = 24 * time.Hour      // fp:session:{id} TTL
	stableTTL   = 90 * 24 * time.Hour // fp:stable:{hash} sorted-set TTL
	volatileTTL = 90 * 24 * time.Hour // fp:volatile:{hash} sorted-set TTL

	sessionWindowSecs  = 600  // look-back window for distinct-session count (10 min)
	volatileWindowSecs = 3600 // look-back window for volatile-hash drift (1 hour)
)

// Repository defines the storage contract. The service layer depends only on
// this interface, keeping it unaware of Redis internals.
type Repository interface {
	Store(ctx context.Context, rec *Record) (*LookupResult, error)
}

// RedisRepository implements Repository using Redis.
type RedisRepository struct {
	client *redis.Client
}

func NewRedisRepository(client *redis.Client) *RedisRepository {
	return &RedisRepository{client: client}
}

// Key helpers
func keySession(sessionID string) string { return fmt.Sprintf("fp:session:%s", sessionID) }
func keyStable(hash string) string       { return fmt.Sprintf("fp:stable:%s", hash) }
func keyVolatile(hash string) string     { return fmt.Sprintf("fp:volatile:%s", hash) }

// Store persists the fingerprint record and returns lookup data for scoring.
//
// Redis key scheme:
//
//	fp:session:{sessionID}   STRING  Full record JSON. TTL: 24 h (configurable).
//	fp:stable:{stableHash}   ZSET    member=sessionID,  score=last-seen unix timestamp.
//	                                  TTL refreshed to 90 days on each sighting.
//	                                  Allows: "how many distinct sessions share this
//	                                  stable identity right now?"
//	fp:volatile:{stableHash} ZSET    member=volatileHash, score=first-seen timestamp.
//	                                  NX: only insert if not already present (first-seen).
//	                                  Allows: "how many distinct rendering states has
//	                                  this device had recently?"
//
// NOTE — rate-limiting this endpoint:
//
//	The fingerprint endpoint is itself a target for enumeration and abuse:
//	a sophisticated attacker can spam it to learn hash collision behaviour or
//	to pollute the stable-hash session counts used in scoring. This endpoint
//	should sit behind the existing multi-tier Redis rate limiter (per-IP and
//	per-session layers) before the handler is reached. A dedicated fingerprint
//	tier with a tighter burst limit (e.g., 5 req/s per IP, 30 req/min per
//	session) is recommended in addition to the global limiter.
func (r *RedisRepository) Store(ctx context.Context, rec *Record) (*LookupResult, error) {
	now := time.Now().Unix()

	// Serialise the record for fp:session storage
	sessionJSON, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("marshal record: %w", err)
	}

	kSession := keySession(rec.SessionID)
	kStable := keyStable(rec.ServerStableHash)
	kVolatile := keyVolatile(rec.ServerStableHash)

	// Pipeline all writes together for a single round-trip.
	pipe := r.client.Pipeline()
	pipe.Set(ctx, kSession, sessionJSON, sessionTTL)

	// Update last-seen timestamp for this session under the stable-hash key.
	pipe.ZAdd(ctx, kStable, redis.Z{Score: float64(now), Member: rec.SessionID})
	pipe.Expire(ctx, kStable, stableTTL)

	// Record first-seen of each distinct volatile hash under the stable-hash key.
	// NX: do not overwrite if the volatile hash was seen before (preserves first-seen score).
	pipe.ZAddArgs(ctx, kVolatile, redis.ZAddArgs{
		NX:      true,
		Members: []redis.Z{{Score: float64(now), Member: rec.ServerVolatileHash}},
	})
	pipe.Expire(ctx, kVolatile, volatileTTL)

	if _, err := pipe.Exec(ctx); err != nil {
		return nil, fmt.Errorf("pipeline exec: %w", err)
	}

	// Read-back: count sessions active in the last sessionWindowSecs seconds.
	sessionCount, err := r.client.ZCount(ctx, kStable,
		fmt.Sprintf("%d", now-sessionWindowSecs), "+inf",
	).Result()
	if err != nil {
		return nil, fmt.Errorf("zcount stable: %w", err)
	}

	// Count distinct volatile hashes first-seen within the volatileWindowSecs window.
	volatileCount, err := r.client.ZCount(ctx, kVolatile,
		fmt.Sprintf("%d", now-volatileWindowSecs), "+inf",
	).Result()
	if err != nil {
		return nil, fmt.Errorf("zcount volatile: %w", err)
	}

	return &LookupResult{
		SessionCount:           int(sessionCount),
		WindowSecs:             sessionWindowSecs,
		DistinctVolatileHashes: int(volatileCount),
		VolatileWindowSecs:     volatileWindowSecs,
	}, nil
}
