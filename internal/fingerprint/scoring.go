package fingerprint

import "fmt"

// ScoreResult holds the computed risk score and the reasons that contributed to it.
// Score ranges: 0–20 clean, 21–50 elevated, 51–79 high, 80–100 block/quarantine.
type ScoreResult struct {
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

// Score computes a point-in-time risk score from 0–100 for a fingerprint record.
//
// This is a STARTING HEURISTIC, not a finished fraud model. Production scoring
// should incorporate per-merchant and per-user historical baselines, velocity
// windows tuned to your traffic patterns, and feedback loops from confirmed
// fraud cases. The weights below are reasonable defaults for a cold-start
// deployment but will need empirical tuning once real traffic is available.
func Score(rec *Record, lookup *LookupResult) ScoreResult {
	var total int
	var reasons []string

	add := func(pts int, reason string) {
		total += pts
		reasons = append(reasons, reason)
	}

	// ── Anti-tamper flags ───────────────────────────────────────────────────
	// Bot/headless indicators carry the highest individual weights because they
	// are nearly unambiguous: a browser that sets navigator.webdriver=true or
	// exposes Puppeteer artefacts is very likely automated.
	for _, flag := range rec.Payload.AntiTamper.Flags {
		switch flag {
		case "webdriver_true", "phantom_detected", "nightmare_detected":
			add(40, fmt.Sprintf("bot_signal:%s", flag))
		case "headless_chrome_ua", "phantom_ua", "selenium_eval",
			"selenium_ide", "dom_automation", "webdriver_script_fn":
			add(30, fmt.Sprintf("automation_signal:%s", flag))
		case "chrome_ua_no_chrome_object", "chrome_no_plugins":
			add(20, fmt.Sprintf("headless_indicator:%s", flag))
		case "native_code_tampered":
			add(25, "native_code_tampered")
		default:
			add(10, fmt.Sprintf("suspicious_flag:%s", flag))
		}
	}

	// ── Hash mismatch ───────────────────────────────────────────────────────
	// Client-computed hashes differ from what the server recomputed from the
	// same raw signals. This can happen due to serialisation differences between
	// JS JSON.stringify and Go json.Marshal, so a small number of false positives
	// are expected. However, a systematic mismatch (e.g., a scraper that pre-
	// computes a fake hash) is a meaningful signal.
	if rec.HashMismatch {
		add(20, "client_hash_mismatch")
	}

	// ── Stable-hash session flood ───────────────────────────────────────────
	// Many distinct sessions sharing the same stableHash in a short time window
	// suggests account-sharing, credential-stuffing, or a compromised device
	// being used by multiple actors simultaneously.
	if lookup != nil {
		window := lookup.WindowSecs
		if window == 0 {
			window = 600 // default: 10-minute window
		}
		n := lookup.SessionCount
		switch {
		case n > 50:
			add(50, fmt.Sprintf("stable_hash_flood:%d_sessions_in_%ds", n, window))
		case n > 20:
			add(30, fmt.Sprintf("stable_hash_many_sessions:%d_in_%ds", n, window))
		case n > 10:
			add(15, fmt.Sprintf("stable_hash_elevated_sessions:%d_in_%ds", n, window))
		}

		// ── Volatile-hash drift ─────────────────────────────────────────────
		// Multiple distinct volatile hashes against the same stable identity in a
		// short period can indicate profile cloning, session hijacking, or a
		// device that is suspiciously re-fingerprinting with different rendering
		// output (e.g., a bot that rotates canvas noise). A single new volatile
		// hash (browser upgrade) is normal and is NOT scored.
		vWindow := lookup.VolatileWindowSecs
		if vWindow == 0 {
			vWindow = 3600 // default: 1-hour window
		}
		dv := lookup.DistinctVolatileHashes
		switch {
		case dv > 10:
			add(20, fmt.Sprintf("volatile_hash_high_drift:%d_hashes_in_%ds", dv, vWindow))
		case dv > 5:
			add(10, fmt.Sprintf("volatile_hash_drift:%d_hashes_in_%ds", dv, vWindow))
		}
	}

	if total > 100 {
		total = 100
	}

	return ScoreResult{Score: total, Reasons: reasons}
}
