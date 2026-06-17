/**
 * fingerprint.js — Device Fingerprinting Collector
 * first-party fraud / bot detection
 *
 * NOT for cross-site tracking or third-party advertising.
 *
 * HIGH-ENTROPY / PII-ADJACENT SIGNALS — audit here before compliance review:
 *   webglRenderer   GPU make/model string; may narrow to exact device model.
 *   canvasHash      Composite of font rendering + GPU rasteriser + OS. Uniquely
 *                   identifies a device at the pixel level.
 *   audioHash       DSP / audio-stack implementation detail. High uniqueness.
 *   fonts.detected  Reveals OS family and installed-software profile.
 *   network.webrtcIPs — DISABLED BY DEFAULT (see ENABLE_WEBRTC_PROBE below).
 *
 */

/* jshint esversion: 11, module: true, browser: true, curly: false */
/* globals performance, CSS, RTCPeerConnection, OfflineAudioContext */
// esversion:11  — enables const/let, arrow fns, async/await, optional chaining (?.),
//                 nullish coalescing (??), destructuring, spread, template literals,
//                 export — all ES6–ES11 features used in this file.
// module:true   — file is an ES module; implies strict mode (silences E007 "use strict").
// browser:true  — adds standard browser globals: window, document, navigator, screen,
//                 crypto, Promise, Set, Map, performance, CSS, devicePixelRatio,
//                 outerWidth/Height, innerWidth/Height, etc.
// curly:false   — do not enforce { } around single-line if bodies (style preference).
// The extra /* globals */ line covers Web APIs that some JSHint versions omit from
// their browser preset: performance, CSS.supports, RTCPeerConnection, OfflineAudioContext.

// WebRTC STUN probe is OFF by default.
// When enabled it can expose the user's internal/VPN IP addresses and
// deanonymise local network topology even behind a VPN. Several browsers
// are actively restricting or removing this capability. Only enable after
// explicit privacy-policy disclosure and legal review.
const ENABLE_WEBRTC_PROBE = false;

const SCHEMA_VERSION = 1;

// ─── Probe timeouts (ms) ─────────────────────────────────────────────────────
// Each probe races against its deadline. Adjust if you have evidence that
// legitimate devices on your traffic need more time for a particular probe.
const TIMEOUTS = {
  navigator:    4000,
  screen:       2000,
  webgl:        2000,
  canvas:       3000,
  audio:        6000,  // internal 3 s giveUp + 3 s margin
  locale:       2000,
  storage:      5000,  // enumerateDevices + permissions.query can be slow
  network:      4000,
  battery:      3000,
  behavioral:   2000,
  antiTamper:   2000,
  fonts:       12000,  // slowest — N canvas measureText calls; allow extra on slow devices
  stableHash:   3000,
  volatileHash: 3000,
};

// ─── Utilities ────────────────────────────────────────────────────────────────

/**
 * sha256hex — SHA-256 of an arbitrary string → lowercase hex.
 * Requires SubtleCrypto, which is only available in secure contexts
 * (HTTPS or localhost). Throws with a descriptive message otherwise so
 * callers can record why hashing failed rather than silently returning null.
 */
async function sha256hex(str) {
  if (!crypto?.subtle) {
    throw new Error('SubtleCrypto unavailable — page must be served over HTTPS or localhost');
  }
  const bytes = new TextEncoder().encode(str);
  const buf   = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * safeSync — wraps synchronous property access inside a probe.
 * Exceptions degrade to null; these are expected (e.g. cross-origin iframe
 * restrictions, sandboxed contexts). Used only within individual probes.
 */
function safeSync(fn) {
  try {
    return fn() ?? null;
  } catch {
    return null;
  }
}

/**
 * safe — wraps an async sub-operation inside a probe (e.g. getHighEntropyValues,
 * enumerateDevices). Rejections degrade to null.
 */
async function safe(fn) {
  try {
    return (await fn()) ?? null;
  } catch {
    return null;
  }
}

// ─── Probe runner ─────────────────────────────────────────────────────────────

/**
 * runProbe — executes a probe function with a hard timeout, capturing any
 * error or timeout into the shared `errors` map.
 *
 * Unlike the previous safe() wrapper, this records WHY a probe returned null:
 *   errors['audio'] === undefined          → probe succeeded
 *   errors['audio'] === 'timed out ...'    → probe hung and was abandoned
 *   errors['audio'] === 'NotAllowedError'  → browser blocked it
 *
 * The server receives probeErrors in meta and can treat a probe that threw
 * differently from one that returned null legitimately (e.g. battery API
 * absent vs. battery probe crashed).
 *
 * @param {string}   name     Probe name, used as key in errors map.
 * @param {Function} fn       Zero-arg function returning a value or Promise.
 * @param {number}   ms       Timeout in milliseconds.
 * @param {Object}   errors   Shared error map; mutated on failure.
 * @returns {Promise<*>}      Probe result, or null on failure/timeout.
 */
async function runProbe(name, fn, ms, errors) {
  let timer;
  const timeoutP = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`${name} probe timed out after ${ms}ms`)),
      ms,
    );
  });
  try {
    // Promise.resolve().then(fn) handles both sync and async fn uniformly:
    // sync exceptions become rejections, sync values become resolutions.
    const result = await Promise.race([Promise.resolve().then(fn), timeoutP]);
    clearTimeout(timer);
    return result ?? null;
  } catch (err) {
    clearTimeout(timer);
    errors[name] = err?.message ?? String(err);
    return null;
  }
}

// ─── Navigator / Browser ─────────────────────────────────────────────────────

async function probeNavigator() {
  const nav = navigator;

  // User-Agent Client Hints: structured UA replacement (Chromium ≥ 90).
  // Falls back to null on browsers that don't support it.
  let userAgentData = null;
  if (nav.userAgentData?.getHighEntropyValues) {
    userAgentData = await safe(() =>
      nav.userAgentData.getHighEntropyValues([
        'architecture', 'bitness', 'brands', 'fullVersionList',
        'mobile', 'model', 'platform', 'platformVersion', 'uaFullVersion',
      ])
    );
  }

  // Plugin list: largely empty in modern Chrome (v57+) due to privacy changes.
  // A non-zero count against a modern Chrome UA is anomalous (older browser or spoofed UA).
  const plugins = safeSync(() => {
    const out = [];
    for (let i = 0; i < nav.plugins.length; i++) {
      out.push({ name: nav.plugins[i].name, filename: nav.plugins[i].filename });
    }
    return out;
  });

  return {
    userAgent:           safeSync(() => nav.userAgent),
    userAgentData,
    language:            safeSync(() => nav.language),
    languages:           safeSync(() => [...(nav.languages ?? [])]),
    platform:            safeSync(() => nav.platform),
    hardwareConcurrency: safeSync(() => nav.hardwareConcurrency),
    deviceMemory:        safeSync(() => nav.deviceMemory),   // granular in GB; imprecise by design
    maxTouchPoints:      safeSync(() => nav.maxTouchPoints),
    pdfViewerEnabled:    safeSync(() => nav.pdfViewerEnabled),
    cookieEnabled:       safeSync(() => nav.cookieEnabled),
    doNotTrack:          safeSync(() => nav.doNotTrack),
    webdriver:           safeSync(() => nav.webdriver),      // bot signal: true = automated driver
    plugins,
    mimeTypesLength:     safeSync(() => nav.mimeTypes?.length),
  };
}

// ─── Screen / Display ────────────────────────────────────────────────────────

function probeScreen() {
  const s = screen;
  return {
    width:            safeSync(() => s.width),
    height:           safeSync(() => s.height),
    availWidth:       safeSync(() => s.availWidth),
    availHeight:      safeSync(() => s.availHeight),
    colorDepth:       safeSync(() => s.colorDepth),
    pixelDepth:       safeSync(() => s.pixelDepth),
    devicePixelRatio: safeSync(() => devicePixelRatio),
    orientationType:  safeSync(() => s.orientation?.type),
    isExtended:       safeSync(() => s.isExtended),          // multi-monitor indicator
    // outerWidth vs innerWidth delta encodes DevTools dock state and browser zoom level
    outerWidth:  safeSync(() => outerWidth),
    innerWidth:  safeSync(() => innerWidth),
    outerHeight: safeSync(() => outerHeight),
    innerHeight: safeSync(() => innerHeight),
  };
}

// ─── WebGL ────────────────────────────────────────────────────────────────────

function probeWebGL() {
  const canvas = document.createElement('canvas');
  const gl     = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
  if (!gl) return { supported: false };

  // WEBGL_debug_renderer_info exposes the unmasked GPU string (HIGH ENTROPY).
  // Firefox 53+ and some Safari versions have removed or gated this extension
  // behind privacy controls; we fall back to the masked vendor/renderer strings.
  const dbg      = gl.getExtension('WEBGL_debug_renderer_info');
  const vendor   = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL)   : gl.getParameter(gl.VENDOR);
  const renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);

  return {
    supported: true,
    vendor,
    renderer,
    version:                safeSync(() => gl.getParameter(gl.VERSION)),
    shadingLanguageVersion: safeSync(() => gl.getParameter(gl.SHADING_LANGUAGE_VERSION)),
    extensions:             safeSync(() => gl.getSupportedExtensions() ?? []),
  };
}

// ─── Canvas 2D fingerprint ────────────────────────────────────────────────────

async function probeCanvas() {
  const canvas = document.createElement('canvas');
  canvas.width  = 300;
  canvas.height = 70;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  // Composite scene exercises: subpixel rendering, anti-aliasing, font hinting,
  // colour blending, and arc rasterisation — all vary by OS/GPU/driver.
  ctx.fillStyle = '#f0f4f8';
  ctx.fillRect(0, 0, 300, 70);

  ctx.font      = '18px Arial, Helvetica, sans-serif';
  ctx.fillStyle = '#006633';
  // Bengali characters exercise additional glyph shaping paths.
  ctx.fillText('Bangladesh ☉ چط বাংলা', 10, 28);

  ctx.font      = '14px Georgia, "Times New Roman", serif';
  ctx.fillStyle = '#990000';
  ctx.fillText('1234567890 éàüñαβγ', 10, 52);

  ctx.globalAlpha = 0.55;
  ctx.fillStyle   = '#ff6600';
  ctx.beginPath();
  ctx.arc(275, 35, 22, 0, Math.PI * 2);
  ctx.fill();
  ctx.globalAlpha = 1;

  return sha256hex(canvas.toDataURL());
}

// ─── Audio fingerprint ────────────────────────────────────────────────────────

async function probeAudio() {
  // OfflineAudioContext renders silently without audio output, so it does NOT
  // trigger autoplay-policy prompts that would block an online AudioContext.
  // If the browser blocks it anyway (e.g., strict privacy mode), we degrade
  // gracefully; the error is captured by the outer runProbe() call.
  if (typeof OfflineAudioContext === 'undefined') return null;

  return new Promise((resolve, reject) => {
    // settled flag prevents double-resolution when the internal giveUp timeout
    // fires at the same time as startRendering() resolves.
    let settled = false;
    const settle = (val, err) => {
      if (settled) return;
      settled = true;
      clearTimeout(giveUp);
      // Explicit if/else avoids W030 "expression used as statement" (ternary with side effects).
      if (err) { reject(err); } else { resolve(val); }
    };

    // Internal 3 s deadline — runProbe() wraps us with an additional outer
    // timeout (TIMEOUTS.audio = 6 s), so the inner one fires first.
    const giveUp = setTimeout(() => settle(null), 3000);

    let ctx;
    try {
      ctx = new OfflineAudioContext(1, 44100, 44100);
    } catch (err) {
      settle(null, err);
      return;
    }

    const osc        = ctx.createOscillator();
    const compressor = ctx.createDynamicsCompressor();

    osc.type            = 'triangle';
    osc.frequency.value = 10000;

    // DynamicsCompressor parameter values are implementation-defined;
    // the rendered float output encodes the browser's WebAudio build.
    compressor.threshold.value = -50;
    compressor.knee.value      = 40;
    compressor.ratio.value     = 12;
    compressor.attack.value    = 0;
    compressor.release.value   = 0.25;

    osc.connect(compressor);
    compressor.connect(ctx.destination);
    osc.start(0);

    ctx.startRendering()
      .then(async buf => {
        try {
          const samples = Array.from(buf.getChannelData(0).slice(0, 64));
          settle(await sha256hex(samples.join(',')));
        } catch (err) {
          settle(null, err);  // sha256hex failed (e.g. non-secure context)
        }
      })
      .catch(err => settle(null, err));
  });
}

// ─── Font detection ───────────────────────────────────────────────────────────
// HIGH ENTROPY — the detected font set reveals OS family and installed software.
// This is the SLOWEST probe because it performs N canvas measureText calls
// synchronously. It starts concurrently with other probes but typically finishes
// last. TIMEOUTS.fonts is set generously to accommodate slow devices.

async function probeFonts() {
  const t0 = performance.now();

  const candidates = [
    // Windows
    'Arial', 'Arial Black', 'Calibri', 'Cambria', 'Comic Sans MS',
    'Consolas', 'Courier New', 'Georgia', 'Impact', 'Lucida Console',
    'Segoe UI', 'Tahoma', 'Times New Roman', 'Trebuchet MS', 'Verdana',
    'Webdings', 'Wingdings',
    // macOS / Apple
    'American Typewriter', 'Andale Mono', 'Apple Chancery', 'Baskerville',
    'Copperplate', 'Futura', 'Geneva', 'Gill Sans', 'Helvetica', 'Herculanum',
    'Lucida Grande', 'Optima', 'Palatino', 'Papyrus', 'Skia',
    'Zapf Dingbats', 'Zapfino',
    // Linux
    'DejaVu Sans', 'DejaVu Serif', 'FreeMono', 'Liberation Mono',
    'Liberation Sans', 'Liberation Serif', 'Nimbus Mono PS', 'Ubuntu',
    // Web / cross-platform
    'Roboto', 'Open Sans', 'Lato', 'Noto Sans', 'Source Code Pro',
    'Inconsolata', 'Fira Code', 'Droid Sans',
    // Bengali (core Bangladesh audience)
    'Kalpurush', 'SolaimanLipi', 'Ekushey Punarbhaba', 'Noto Sans Bengali',
    // Arabic / Urdu (adjacent markets)
    'Scheherazade', 'Amiri', 'Noto Naskh Arabic',
  ];

  const cvs = document.createElement('canvas');
  const ctx = cvs.getContext('2d');
  if (!ctx) return { detected: [], probeMs: 0 };

  const PROBE    = 'mmmmmmmmmmlli';
  const SIZE     = '72px';
  const FALLBACK = 'monospace';

  ctx.font = `${SIZE} ${FALLBACK}`;
  const baseWidth = ctx.measureText(PROBE).width;

  const detected = [];
  for (const font of candidates) {
    ctx.font = `${SIZE} '${font}', ${FALLBACK}`;
    if (ctx.measureText(PROBE).width !== baseWidth) detected.push(font);
  }

  return { detected, probeMs: Math.round(performance.now() - t0) };
}

// ─── Timezone / Locale ────────────────────────────────────────────────────────

function probeLocale() {
  const opts = safeSync(() => Intl.DateTimeFormat().resolvedOptions());
  return {
    timezone:          opts?.timeZone,
    locale:            opts?.locale,
    calendar:          opts?.calendar,
    numberingSystem:   opts?.numberingSystem,
    timezoneOffset:    safeSync(() => new Date().getTimezoneOffset()),
    formattedNumber:   safeSync(() => new Intl.NumberFormat().format(1234567.89)),
    formattedDate:     safeSync(() => new Intl.DateTimeFormat().format(new Date(2000, 0, 15))),
    formattedCurrency: safeSync(() =>
      new Intl.NumberFormat(undefined, { style: 'currency', currency: 'BDT' }).format(999.99)
    ),
  };
}

// ─── Storage / Capabilities ───────────────────────────────────────────────────

async function probeStorage() {
  // Permission state queries only — we NEVER request/prompt the user here.
  const permissions = {};
  if (navigator.permissions?.query) {
    for (const name of ['geolocation', 'notifications', 'camera', 'microphone']) {
      permissions[name] = await safe(() =>
        navigator.permissions.query({ name }).then(r => r.state)
      );
    }
  }

  // enumerateDevices: labels are empty strings until the user grants access.
  // We capture device count + kind — a real but low-detail signal pre-permission.
  let mediaDevices = null;
  if (navigator.mediaDevices?.enumerateDevices) {
    mediaDevices = await safe(async () => {
      const devs = await navigator.mediaDevices.enumerateDevices();
      return devs.map(d => ({ kind: d.kind, hasLabel: !!d.label }));
    });
  }

  return {
    indexedDB:      safeSync(() => typeof indexedDB !== 'undefined'),
    localStorage:   safeSync(() => { localStorage.setItem('__fp', '1'); localStorage.removeItem('__fp'); return true; }),
    sessionStorage: safeSync(() => { sessionStorage.setItem('__fp', '1'); sessionStorage.removeItem('__fp'); return true; }),
    openDatabase:   safeSync(() => typeof openDatabase !== 'undefined'),  // legacy WebSQL
    cssSupports: safeSync(() => ({
      grid:             CSS.supports('display', 'grid'),
      containerQueries: CSS.supports('container-type', 'inline-size'),
      colorP3:          CSS.supports('color', 'color(display-p3 1 0 0)'),
      hasSelector:      CSS.supports('selector(:has(*))'),
    })),
    permissions,
    mediaDevices,
    requestIdleCallback: safeSync(() => typeof requestIdleCallback !== 'undefined'),
    broadcastChannel:    safeSync(() => typeof BroadcastChannel !== 'undefined'),
    serviceWorker:       safeSync(() => 'serviceWorker' in navigator),
    sharedWorker:        safeSync(() => typeof SharedWorker !== 'undefined'),
  };
}

// ─── Network / Connection ─────────────────────────────────────────────────────

async function probeNetwork() {
  const conn = navigator.connection ?? navigator.mozConnection ?? navigator.webkitConnection;
  const connection = conn ? {
    effectiveType: safeSync(() => conn.effectiveType),
    downlink:      safeSync(() => conn.downlink),
    rtt:           safeSync(() => conn.rtt),
    saveData:      safeSync(() => conn.saveData),
    type:          safeSync(() => conn.type),
  } : null;

  let webrtcIPs = null;
  if (ENABLE_WEBRTC_PROBE) {
    webrtcIPs = await safe(collectWebRTCIPs);
  }

  return { connection, webrtcIPs };
}

async function collectWebRTCIPs() {
  return new Promise(resolve => {
    const ips = new Set();
    const pc  = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    pc.createDataChannel('');
    pc.createOffer().then(o => pc.setLocalDescription(o));
    const done = () => { pc.close(); resolve([...ips]); };
    pc.onicecandidate = e => {
      if (!e.candidate) { done(); return; }
      const m = e.candidate.candidate.match(/(\d+\.\d+\.\d+\.\d+)/g);
      if (m) m.forEach(ip => ips.add(ip));
    };
    setTimeout(done, 2000);
  });
}

// ─── Battery ──────────────────────────────────────────────────────────────────

async function probeBattery() {
  // Battery Status API: removed in Firefox 52+, never in Safari.
  // Chrome still exposes it but quantises level values as a fingerprinting defence.
  if (!navigator.getBattery) return null;
  return safe(async () => {
    const b = await navigator.getBattery();
    return {
      charging:        b.charging,
      level:           b.level,
      chargingTime:    b.chargingTime,
      dischargingTime: b.dischargingTime,
    };
  });
}

// ─── Behavioral / Environment ─────────────────────────────────────────────────

function probeBehavioral() {
  // Math edge cases: floating-point results differ across JS engine builds,
  // CPU architectures (x86 vs ARM), and compiler optimisation flags.
  const mathFP = safeSync(() => ({
    sin1:        Math.sin(1),
    cos1:        Math.cos(1),
    tan1:        Math.tan(1),
    atan2:       Math.atan2(1e300, 1e300),
    exp1:        Math.exp(1),
    log1:        Math.log(Math.PI),
    sqrt2:       Math.sqrt(2),
    toFixed:     (0.1 + 0.2).toFixed(20),
    toPrecision: Math.PI.toPrecision(20),
  }));

  // Error.stack format encodes JS engine and version (V8 vs SpiderMonkey vs JSC).
  const errorStack = safeSync(() => new Error('fp').stack?.split('\n').slice(0, 3).join('|'));

  // Intl rounding and numeral encoding can vary between engine versions.
  const intlFP = safeSync(() => ({
    halfRounding:   new Intl.NumberFormat('en', { maximumFractionDigits: 0 }).format(0.5),
    arabicNumerals: new Intl.NumberFormat('ar').format(123456),
  }));

  return {
    mathFP,
    errorStack,
    intlFP,
    // performance.memory: Chrome / Edge only; values are deliberately coarsened.
    performanceMemory: safeSync(() =>
      performance.memory
        ? { jsHeapSizeLimit: performance.memory.jsHeapSizeLimit,
            totalJSHeapSize: performance.memory.totalJSHeapSize }
        : null
    ),
    // Timing resolution: browsers quantise performance.now() to resist timing attacks.
    timingResolutionMs:  safeSync(() => { const t0 = performance.now(); return performance.now() - t0; }),
    hardwareConcurrency: safeSync(() => navigator.hardwareConcurrency),
  };
}

// ─── Anti-tamper / Headless detection ────────────────────────────────────────

function probeAntiTamper() {
  const flags = [];

  if (navigator.webdriver === true)                   flags.push('webdriver_true');
  if (/HeadlessChrome/i.test(navigator.userAgent))    flags.push('headless_chrome_ua');
  if (/PhantomJS/i.test(navigator.userAgent))         flags.push('phantom_ua');

  // Real Chrome ships with window.chrome; headless / Puppeteer often strips it.
  if (/Chrome/.test(navigator.userAgent) && !window.chrome) {
    flags.push('chrome_ua_no_chrome_object');
  }

  // Real Chrome ships with built-in plugins; headless returns an empty PluginArray.
  if (/Chrome/.test(navigator.userAgent) && navigator.plugins.length === 0) {
    flags.push('chrome_no_plugins');
  }

  // Automation framework artefacts left on window by popular tools.
  if (window._phantom || window.callPhantom)                  flags.push('phantom_detected');
  if (window.__nightmare)                                      flags.push('nightmare_detected');
  if (window.__selenium_evaluate || window.__webdriver_evaluate) flags.push('selenium_eval');
  if (window._Selenium_IDE_Recorder)                          flags.push('selenium_ide');
  if (window.domAutomation || window.domAutomationController) flags.push('dom_automation');
  if (window.__webdriver_script_fn)                           flags.push('webdriver_script_fn');

  // Real browsers always have at least one language.
  if (!navigator.languages || navigator.languages.length === 0) {
    flags.push('no_languages');
  }

  // Proxy / native-function override tampering.
  const nativeIntact = safeSync(() =>
    Function.prototype.toString.call(window.alert).includes('[native code]')
  );
  if (nativeIntact === false) flags.push('native_code_tampered');

  // Missing basic window properties indicate a stripped headless environment.
  if (typeof outerHeight === 'undefined')        flags.push('no_outer_height');
  if (typeof screen.colorDepth === 'undefined')  flags.push('no_color_depth');

  return { flags, score: flags.length };
}

// ─── Stable vs. Volatile hash design ─────────────────────────────────────────
/*
 * WHY SPLIT INTO STABLE + VOLATILE HASHES?
 *
 * A single all-signals hash is brittle for device identity: any minor browser
 * or OS patch can silently change canvas pixel output, WebGL driver strings, or
 * audio DSP results — producing a "new device" hash even though the real hardware
 * is unchanged. This floods fraud signals with false positives and erodes trust
 * in the fingerprint as a continuity signal.
 *
 * STABLE hash covers low-entropy, hardware/OS-level signals that rarely change
 * between browser updates: screen geometry, timezone, language, platform,
 * hardware concurrency, WebGL vendor, Math edge-case output. Use it as the
 * durable "skeleton" identity for device continuity across sessions and for
 * similarity scoring (fuzzy match of stable vectors).
 *
 * VOLATILE hash covers everything else — canvas pixels, WebGL renderer string,
 * audio DSP output, UA string, plugin list. These are highly unique but are
 * expected to drift on browser updates, GPU driver changes, and OS patches.
 * Use it for anomaly detection: a sudden volatile change on a known stable
 * identity may signal a browser upgrade, a cloned profile, or active spoofing.
 *
 * TRADE-OFF: splitting reduces per-hash entropy (either hash alone has less
 * entropy than a combined hash), and the stable/volatile boundary is a judgment
 * call that needs periodic empirical review as browsers add or remove fingerprinting
 * defences.
 *
 * ALTERNATIVES CONSIDERED:
 *   – Single combined hash: maximum uniqueness, minimum durability.
 *   – SimHash / perceptual hash of the full signal vector: supports fuzzy
 *     similarity without splitting but is significantly harder to implement
 *     correctly and verify for correctness.
 *   – Weighted Hamming distance on a binary feature vector: good for clustering
 *     workloads but not for exact Redis key lookups.
 *
 * This split is a pragmatic starting point. A production system should track
 * per-device drift statistics and tune the stable/volatile boundary empirically
 * once real-traffic data is available.
 */

/**
 * buildStableInput constructs the deterministic JSON string that is hashed into
 * stableHash. Key order and serialisation must remain in sync with
 * computeStableHash() in internal/fingerprint/service.go.
 */
function buildStableInput(nav, scr, locale) {
  return JSON.stringify({
    platform:            nav?.platform,
    hardwareConcurrency: nav?.hardwareConcurrency,
    deviceMemory:        nav?.deviceMemory,
    maxTouchPoints:      nav?.maxTouchPoints,
    colorDepth:          scr?.colorDepth,
    pixelDepth:          scr?.pixelDepth,
    screenWidth:         scr?.width,
    screenHeight:        scr?.height,
    timezone:            locale?.timezone,
    language:            nav?.language,
    languages:           nav?.languages,
    pdfViewerEnabled:    nav?.pdfViewerEnabled,
  });
}

// ─── Main collector ───────────────────────────────────────────────────────────

/**
 * collectFingerprint() gathers all device signals concurrently and returns a
 * structured payload ready to POST to /api/v1/fingerprint.
 *
 * Error handling strategy (three layers):
 *
 *   1. safeSync() / safe() — per-property and per-sub-operation guard inside each
 *      probe. A single blocked API (e.g. screen.orientation in an iframe) does
 *      not kill the rest of the probe.
 *
 *   2. runProbe() — per-probe guard with an individual timeout. A probe that hangs
 *      or throws is abandoned after its deadline; the error message is recorded in
 *      probeErrors so the server can distinguish "not supported" from "crashed".
 *      All 12 probes run concurrently via Promise.all; one failure does not
 *      delay the others.
 *
 *   3. Outer try/catch — if something fails at the orchestration level (e.g.
 *      Promise.all itself, or an unexpected exception in result assembly), the
 *      function returns a minimal but valid partial payload rather than throwing
 *      to the caller. The caller always gets an object it can safely POST.
 *
 * @returns {Promise<Object>} Structured fingerprint payload. Never throws.
 */
export async function collectFingerprint() {
  const t0          = performance.now();
  const probeErrors = {};  // populated by runProbe() on failure/timeout

  // Convenience alias that closes over probeErrors.
  const run = (name, fn) => runProbe(name, fn, TIMEOUTS[name], probeErrors);

  try {
    // All independent probes start concurrently. Promise.all is safe here
    // because run() never rejects — errors are captured into probeErrors.
    const [
      nav, scr, webgl, canvasHash, audioHash,
      locale, storage, network, battery,
      behavioral, antiTamper,
      fonts,   // slowest — font probe finishes last in practice
    ] = await Promise.all([
      run('navigator',   probeNavigator),
      run('screen',      probeScreen),
      run('webgl',       probeWebGL),
      run('canvas',      probeCanvas),
      run('audio',       probeAudio),
      run('locale',      probeLocale),
      run('storage',     probeStorage),
      run('network',     probeNetwork),
      run('battery',     probeBattery),
      run('behavioral',  probeBehavioral),
      run('antiTamper',  probeAntiTamper),
      run('fonts',       probeFonts),
    ]);

    // Low-entropy, OS/hardware-level signals: rarely change across browser updates.
    const stable = {
      platform:            nav?.platform,
      hardwareConcurrency: nav?.hardwareConcurrency,
      deviceMemory:        nav?.deviceMemory,
      maxTouchPoints:      nav?.maxTouchPoints,
      colorDepth:          scr?.colorDepth,
      pixelDepth:          scr?.pixelDepth,
      screenWidth:         scr?.width,
      screenHeight:        scr?.height,
      screenAvailWidth:    scr?.availWidth,
      screenAvailHeight:   scr?.availHeight,
      devicePixelRatio:    scr?.devicePixelRatio,
      timezone:            locale?.timezone,
      language:            nav?.language,
      languages:           nav?.languages,
      pdfViewerEnabled:    nav?.pdfViewerEnabled,
      cookieEnabled:       nav?.cookieEnabled,
      webglVendor:         webgl?.vendor,
      mathFP:              behavioral?.mathFP,
    };

    // Higher-entropy signals: expected to drift on browser/OS updates.
    // Named volatile_ locally to avoid shadowing the (non-reserved but
    // confusing) identifier "volatile".
    const volatile_ = {
      userAgent:       nav?.userAgent,
      userAgentData:   nav?.userAgentData,
      plugins:         nav?.plugins,
      mimeTypesLength: nav?.mimeTypesLength,
      doNotTrack:      nav?.doNotTrack,
      webdriver:       nav?.webdriver,
      orientationType: scr?.orientationType,
      isExtended:      scr?.isExtended,
      outerWidth:      scr?.outerWidth,
      innerWidth:      scr?.innerWidth,
      outerHeight:     scr?.outerHeight,
      innerHeight:     scr?.innerHeight,
      locale,
      storage,
      network,
      battery,
      behavioral,
    };

    const graphics = {
      canvasHash,
      webglVendor:     webgl?.vendor,
      webglRenderer:   webgl?.renderer,  // HIGH ENTROPY — see file-top comment
      webglVersion:    webgl?.version,
      webglExtensions: webgl?.extensions,
      audioHash,
    };

    const safeAntiTamper = antiTamper ?? { flags: [], score: 0 };

    // Hash computation also runs through runProbe() so failures (e.g. non-secure
    // context where SubtleCrypto is unavailable) land in probeErrors, not throws.
    const [stableHash, volatileHash] = await Promise.all([
      run('stableHash',   () => sha256hex(buildStableInput(nav, scr, locale))),
      run('volatileHash', () => sha256hex(JSON.stringify({ graphics, volatile: volatile_, antiTamper: safeAntiTamper }))),
    ]);

    return {
      meta: {
        collectedAt:          new Date().toISOString(),
        collectionDurationMs: Math.round(performance.now() - t0),
        schemaVersion:        SCHEMA_VERSION,
        // probeErrors is {} on a fully clean collection. Non-empty entries let
        // the server know which signals are absent and why, which is itself a
        // signal (a probe that always times out may indicate a non-standard env).
        probeErrors,
        partial: false,
      },
      stableHash,
      volatileHash,
      stable,
      volatile: volatile_,
      graphics,
      fonts:      fonts ?? { detected: [], probeMs: 0 },
      network:    network?.connection ?? null,
      antiTamper: safeAntiTamper,
      raw: {
        navigator:  nav,
        screen:     scr,
        webgl,
        locale,
        storage,
        network,
        battery,
        behavioral,
        fonts,
        antiTamper,
      },
    };

  } catch (err) {
    // Layer 3: catastrophic failure at the orchestration level. Return a minimal
    // valid payload so the caller always gets something it can safely handle
    // (display an error state, skip the POST, or POST the partial payload so the
    // server can score it as high-risk due to missing signals).
    return {
      meta: {
        collectedAt:          new Date().toISOString(),
        collectionDurationMs: Math.round(performance.now() - t0),
        schemaVersion:        SCHEMA_VERSION,
        probeErrors: { ...probeErrors, collector: err?.message ?? String(err) },
        partial: true,
      },
      stableHash:   null,
      volatileHash: null,
      stable:       {},
      volatile:     {},
      graphics:     {},
      fonts:        { detected: [], probeMs: 0 },
      network:      null,
      antiTamper:   { flags: [], score: 0 },
      raw:          {},
    };
  }
}
