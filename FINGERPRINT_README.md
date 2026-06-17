# Device Fingerprinting — Implementation Notes

## Stable vs. Volatile hash split

Every device produces two hashes on each visit.

### `stableHash`

Computed from signals that are tied to the physical hardware and OS configuration
and rarely change between browser patch updates:

| Signal | Why stable |
|---|---|
| `platform` | OS family string (`Win32`, `MacIntel`, …) |
| `hardwareConcurrency` | CPU core count |
| `deviceMemory` | RAM bucket (0.25 – 8 GB, capped) |
| `maxTouchPoints` | Fixed by hardware |
| `colorDepth` / `pixelDepth` | Display panel characteristic |
| `screenWidth` / `screenHeight` | Physical resolution |
| `timezone` | Set by user's OS, changes rarely |
| `language` / `languages` | Browser/OS language setting |
| `pdfViewerEnabled` | Browser capability flag |
| `mathFP` | Floating-point edge cases; stable per CPU+engine build |

**Use it for:** device continuity across sessions, Redis key lookups
(`fp:stable:{stableHash}`), similarity scoring.

### `volatileHash`

Computed from signals that are unique but drift on browser updates:

- Canvas 2D pixel rendering (changes on Chrome minor patch if GPU driver updates)
- WebGL renderer string (changes on GPU driver update)
- Audio DSP output hash (changes on WebAudio engine update)
- UA string, plugin list, behavioral/environmental probes

**Use it for:** anomaly detection. A sudden volatile change on a known stable
identity may indicate a browser upgrade (benign), a cloned profile, or active
fingerprint spoofing.

### Why not a single combined hash?

A combined hash is maximally unique but brittle: any browser auto-update that
touches canvas or WebGL output silently "creates" a new device, flooding fraud
signals with false positives. The stable+volatile split lets the server do
**similarity scoring** (fuzzy match of stable vectors) instead of requiring an
exact combined match.

### Alternatives considered

| Approach | Trade-off |
|---|---|
| Single combined hash | Maximum uniqueness, poor durability |
| SimHash / perceptual hash of full signal vector | Fuzzy matching without splitting; harder to implement and verify |
| Weighted Hamming on binary feature vector | Good for clustering, not for Redis key lookups |

---

## Extending the scoring weights

Scoring lives in `internal/fingerprint/scoring.go` in the `Score()` function.
All weights are plain `int` constants defined inline; change them there.

### Current weight table

| Signal | Points |
|---|---|
| `webdriver_true`, `phantom_detected`, `nightmare_detected` | 40 |
| `headless_chrome_ua`, `selenium_eval`, `dom_automation`, etc. | 30 |
| `chrome_ua_no_chrome_object`, `chrome_no_plugins` | 20 |
| `native_code_tampered` | 25 |
| Other unknown flags | 10 each |
| Client hash mismatch | 20 |
| > 50 sessions / stableHash in 10 min | 50 |
| > 20 sessions / stableHash in 10 min | 30 |
| > 10 sessions / stableHash in 10 min | 15 |
| > 10 distinct volatile hashes in 1 hour | 20 |
| > 5 distinct volatile hashes in 1 hour | 10 |

Score is capped at 100.

### Recommended tuning steps

1. **Baseline per merchant.** A shared-device kiosk legitimately has many sessions
   per stableHash. Store a per-merchant multiplier and scale the flood thresholds.

2. **Whitelist known good devices.** Devices whose stableHash has been clean for
   N days and seen in > M legitimate transactions can be given a negative score
   offset (trust bonus).

3. **Feed confirmed fraud back in.** When a transaction is confirmed fraudulent,
   retroactively raise the score of the stableHash involved and lower the session
   flood threshold for that hash permanently.

4. **Tune window sizes.** The 10-minute session window and 1-hour volatile-drift
   window in `repository.go` (`sessionWindowSecs`, `volatileWindowSecs`) are
   starting points. Analyse your traffic distribution and adjust.

5. **Add a `volatileHash` drift velocity signal.** Track _rate of change_ (how
   often the volatile hash changes per hour) rather than just distinct count.
   Rapid cycling of volatile hashes against the same stable identity is a strong
   canvas-noise evasion signal.

---

## Compliance checklist

- [ ] Consent gate wired in before `collectFingerprint()` is called.
- [ ] Privacy policy updated to disclose device fingerprinting for fraud detection.
- [ ] Retention periods reviewed: session data 24 h, device data 90 days (adjust
      per local data-protection regulation).
- [ ] Data minimisation: confirm that `raw.*` blob in Redis is needed; consider
      storing only the hashes + scoring inputs in production.
- [ ] GPU renderer string (`webglRenderer`) and canvas hash (`canvasHash`) flagged
      in your data inventory as high-entropy device identifiers.
- [ ] DPO / legal sign-off obtained before enabling `ENABLE_WEBRTC_PROBE`.
