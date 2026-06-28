#!/usr/bin/env node
/*
 * vibesafe — run this before you ship your AI-built app.
 *
 * It checks the three things that most often leak a vibe-coded app's data:
 *   1. Secret keys left in your code (Stripe, OpenAI, Supabase service key, etc.)
 *   2. Your .env (passwords/keys file) accidentally uploaded to GitHub
 *   3. Your Supabase database left open to the whole internet (RLS off)
 *
 * Zero dependencies. Reads your project, never changes it, never sends your code anywhere.
 * The only network calls go straight to YOUR Supabase URL to test if it's open.
 */

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, extname, basename } from "node:path";
import { execSync } from "node:child_process";

// ---------- tiny color helpers (no deps) ----------
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = (s) => c("31", s);
const yellow = (s) => c("33", s);
const green = (s) => c("32", s);
const bold = (s) => c("1", s);
const dim = (s) => c("2", s);
const cyan = (s) => c("36", s);

const ROOT = process.cwd();
const findings = []; // {level: 'red'|'yellow'|'green', title, detail, fix}

// ---------- file walking ----------
const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", ".nuxt", "out",
  ".vercel", ".netlify", "coverage", ".cache", ".turbo", "vendor",
  ".expo", "ios", "android", ".svelte-kit",
]);
const SCAN_EXT = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro", ".mjs", ".cjs",
  ".html", ".env", ".json", ".py", ".rb", ".go", ".php", ".txt", ".yml", ".yaml",
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024; // skip files > 2MB

function walk(dir, files = []) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return files; }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      walk(full, files);
    } else if (e.isFile()) {
      const ext = extname(e.name);
      const isEnv = e.name === ".env" || e.name.startsWith(".env");
      if (SCAN_EXT.has(ext) || isEnv) {
        try {
          if (statSync(full).size <= MAX_FILE_BYTES) files.push(full);
        } catch { /* ignore */ }
      }
    }
  }
  return files;
}

// ---------- secret patterns ----------
// Each: name, regex, where it's dangerous, the plain fix.
const SECRET_PATTERNS = [
  { name: "Stripe secret key", re: /sk_live_[0-9a-zA-Z]{16,}/g, sev: "red",
    why: "This is your LIVE Stripe key. Anyone who finds it can charge cards and move your money." },
  { name: "Stripe test secret key", re: /sk_test_[0-9a-zA-Z]{16,}/g, sev: "yellow",
    why: "A Stripe test key. Not live money, but it should never be public." },
  { name: "Stripe restricted key", re: /rk_live_[0-9a-zA-Z]{16,}/g, sev: "red",
    why: "A live Stripe restricted key. Should never be public." },
  { name: "OpenAI API key", re: /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g, sev: "red",
    why: "Your OpenAI key. Anyone who finds it can run up your bill." },
  { name: "Anthropic API key", re: /sk-ant-[A-Za-z0-9_-]{20,}/g, sev: "red",
    why: "Your Anthropic (Claude) key. Anyone who finds it can run up your bill." },
  { name: "AWS access key", re: /AKIA[0-9A-Z]{16}/g, sev: "red",
    why: "An AWS access key. This can expose your whole cloud account." },
  { name: "Google API key", re: /AIza[0-9A-Za-z_-]{35}/g, sev: "yellow",
    why: "A Google API key. Restrict it or someone can use your quota." },
  { name: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, sev: "red",
    why: "A GitHub access token. This can give access to your repos." },
  { name: "GitHub fine-grained token", re: /github_pat_[A-Za-z0-9_]{50,}/g, sev: "red",
    why: "A GitHub personal access token. This can give access to your repos." },
  { name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, sev: "red",
    why: "A private key is sitting in your code. These are meant to stay secret, always." },
];

// A Supabase/JWT token that carries the service_role (god-mode) claim.
function findServiceRoleKeys(text) {
  const hits = [];
  const jwtRe = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
  let m;
  while ((m = jwtRe.exec(text)) !== null) {
    const token = m[0];
    try {
      const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64").toString("utf8"));
      if (payload && payload.role === "service_role") hits.push(token);
    } catch { /* not a readable jwt */ }
  }
  return hits;
}

// Find a Supabase project URL and an anon key, so we can test if the DB is open.
function findSupabaseCreds(allText) {
  const urlMatch = allText.match(/https:\/\/([a-z0-9]{16,})\.supabase\.co/);
  let url = urlMatch ? `https://${urlMatch[1]}.supabase.co` : null;
  let anonKey = null;
  const jwtRe = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
  let m;
  while ((m = jwtRe.exec(allText)) !== null) {
    try {
      const payload = JSON.parse(Buffer.from(m[0].split(".")[1], "base64").toString("utf8"));
      if (payload && payload.role === "anon") { anonKey = m[0]; if (!url && payload.ref) url = `https://${payload.ref}.supabase.co`; break; }
    } catch { /* skip */ }
  }
  return { url, anonKey };
}

// ---------- CHECK 1 + the NEXT_PUBLIC trap, while scanning files ----------
function scanForSecrets(files) {
  const dangerousPublicPrefix = /(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|STRIPE_SECRET|API_KEY|TOKEN|PASSWORD)[A-Z0-9_]*/g;
  let allText = "";
  const secretHits = []; // {file, name, why, sev}
  const publicTrapHits = [];
  const serviceRoleHits = [];

  for (const f of files) {
    let text;
    try { text = readFileSync(f, "utf8"); } catch { continue; }
    allText += "\n" + text;
    const rel = relative(ROOT, f);

    // .env is the CORRECT place for secrets — don't flag keys inside it as "leaked in code".
    // The real .env risk (it being committed to git) is handled by checkEnvCommitted().
    const isEnvFile = basename(f) === ".env" || basename(f).startsWith(".env");
    if (isEnvFile) continue;

    for (const p of SECRET_PATTERNS) {
      p.re.lastIndex = 0;
      if (p.re.test(text)) secretHits.push({ file: rel, name: p.name, why: p.why, sev: p.sev });
    }
    for (const t of findServiceRoleKeys(text)) {
      serviceRoleHits.push({ file: rel });
    }
    dangerousPublicPrefix.lastIndex = 0;
    let pm;
    while ((pm = dangerousPublicPrefix.exec(text)) !== null) {
      publicTrapHits.push({ file: rel, varName: pm[0] });
    }
  }
  return { allText, secretHits, publicTrapHits, serviceRoleHits };
}

// ---------- CHECK 2: is .env committed to git? ----------
function checkEnvCommitted() {
  let tracked = [];
  try {
    const out = execSync("git ls-files", { cwd: ROOT, stdio: ["ignore", "pipe", "ignore"] }).toString();
    tracked = out.split("\n").filter(Boolean);
  } catch {
    return { isGitRepo: false, committed: [], gitignoreHasEnv: null };
  }
  const committed = tracked.filter((f) => {
    const b = basename(f);
    return b === ".env" || (b.startsWith(".env") && !b.endsWith(".example") && !b.endsWith(".sample") && b !== ".env.template");
  });
  let gitignoreHasEnv = false;
  if (existsSync(join(ROOT, ".gitignore"))) {
    try {
      const gi = readFileSync(join(ROOT, ".gitignore"), "utf8");
      gitignoreHasEnv = /^\s*\.env\b/m.test(gi) || /(^|\/)\.env\*?/m.test(gi);
    } catch { /* ignore */ }
  }
  return { isGitRepo: true, committed, gitignoreHasEnv };
}

// ---------- CHECK 3: is the Supabase database open to the world? ----------
async function checkSupabaseOpen(url, anonKey) {
  // Returns {tested:false} if we can't test, else {tested:true, exposed:[...], checked:n}
  if (!url || !anonKey) return { tested: false };
  if (typeof fetch !== "function") return { tested: false, reason: "node-too-old" };
  const headers = { apikey: anonKey, Authorization: `Bearer ${anonKey}` };
  let tables = [];
  try {
    const res = await fetch(`${url}/rest/v1/`, { headers });
    if (res.ok) {
      const spec = await res.json();
      // Supabase returns an OpenAPI spec; tables are the keys under "definitions" or "paths".
      if (spec && spec.definitions) tables = Object.keys(spec.definitions);
      else if (spec && spec.paths) tables = Object.keys(spec.paths).map((p) => p.replace(/^\//, "")).filter((p) => p && !p.startsWith("rpc"));
    }
  } catch {
    return { tested: false, reason: "no-network" };
  }
  tables = tables.filter((t) => t && !t.includes("{") && t !== "rpc");
  if (tables.length === 0) return { tested: true, exposed: [], checked: 0, foundTables: false };

  const exposed = [];
  let checked = 0;
  for (const t of tables.slice(0, 25)) {
    checked++;
    try {
      const res = await fetch(`${url}/rest/v1/${encodeURIComponent(t)}?select=*&limit=1`, { headers });
      if (res.ok) {
        const rows = await res.json();
        if (Array.isArray(rows) && rows.length > 0) {
          exposed.push({ table: t, sampleCols: Object.keys(rows[0]).slice(0, 6) });
        }
      }
    } catch { /* skip table */ }
  }
  return { tested: true, exposed, checked, foundTables: true };
}

// ---------- report ----------
function line() { console.log(dim("─".repeat(58))); }

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.log(`
${bold("vibesafe")} — run this before you ship your AI-built app.

Usage:
  npx vibesafe            run all checks in the current folder
  npx vibesafe --help     show this help

It checks for: leaked secret keys, an uploaded .env file, and a
Supabase database left open to the internet. It never changes your
code and never sends your code anywhere.
`);
    return;
  }

  console.log("");
  console.log(bold(cyan("  vibesafe")) + dim("  — checking your app before you ship it…"));
  console.log(dim("  (reads your project, changes nothing, sends nothing)"));
  console.log("");

  const files = walk(ROOT);
  const { allText, secretHits, publicTrapHits, serviceRoleHits } = scanForSecrets(files);
  const env = checkEnvCommitted();
  const { url, anonKey } = findSupabaseCreds(allText);
  const supa = await checkSupabaseOpen(url, anonKey);

  let redCount = 0, yelCount = 0;

  // ---- Result: open database (the big one) ----
  if (supa.tested && supa.exposed && supa.exposed.length > 0) {
    redCount++;
    console.log("  " + bold(`🔴 Anyone on the internet can read your database right now.`));
    console.log("     Your Supabase tables are not protected. Using only the public key,");
    console.log("     this tool just read real rows from:");
    for (const e of supa.exposed) {
      console.log("       " + bold(e.table) + dim(`  (columns: ${e.sampleCols.join(", ")}${e.sampleCols.length >= 6 ? ", …" : ""})`));
    }
    console.log(green("     FIX: ") + "Turn on Row Level Security (RLS) for these tables in Supabase.");
    console.log(dim("       Supabase → Authentication → Policies → enable RLS on each table,"));
    console.log(dim("       then add a policy so users only see their own rows."));
    console.log("");
  } else if (supa.tested && supa.foundTables) {
    console.log("  " + green("🟢 Your database did not return data to the public key.") + dim(" (looks protected)"));
    console.log("");
  } else if (url && !supa.tested) {
    yelCount++;
    console.log("  " + yellow("🟡 You use Supabase, but I couldn't test it from here.") );
    console.log(dim("     Make sure Row Level Security (RLS) is ON for every table before you ship."));
    console.log("");
  }

  // ---- Result: service_role key in code ----
  if (serviceRoleHits.length > 0) {
    redCount++;
    const f = [...new Set(serviceRoleHits.map((h) => h.file))];
    console.log("  " + bold("🔴 Your Supabase SERVICE key (god-mode) is in your code."));
    console.log("     This key ignores all security rules. If it ships to the browser,");
    console.log("     anyone can read and delete everything.");
    console.log(dim("     Found in: " + f.join(", ")));
    console.log(green("     FIX: ") + "Remove it from any client/frontend code. It belongs ONLY on a server.");
    console.log(dim("       Then rotate it in Supabase → Settings → API (the old one is burned)."));
    console.log("");
  }

  // ---- Result: leaked secrets ----
  if (secretHits.length > 0) {
    const reds = secretHits.filter((h) => h.sev === "red");
    const yels = secretHits.filter((h) => h.sev === "yellow");
    if (reds.length) redCount++;
    if (yels.length) yelCount++;
    console.log("  " + bold((reds.length ? "🔴" : "🟡") + " Secret keys found in your code.") );
    const seen = new Set();
    for (const h of secretHits) {
      const k = h.name + h.file;
      if (seen.has(k)) continue; seen.add(k);
      const label = h.sev === "red" ? bold(h.name) : h.name;
      console.log("       " + label + dim("  in " + h.file));
      console.log(dim("         " + h.why));
    }
    console.log(green("     FIX: ") + "Move these into environment variables (a .env file), never in code.");
    console.log(dim("       Then rotate each key — once it's been in code, treat it as burned."));
    console.log("");
  }

  // ---- Result: NEXT_PUBLIC trap ----
  if (publicTrapHits.length > 0) {
    yelCount++;
    const seen = new Set();
    console.log("  " + yellow("🟡 A secret may be exposed to the browser via a PUBLIC variable."));
    for (const h of publicTrapHits) {
      const k = h.varName + h.file; if (seen.has(k)) continue; seen.add(k);
      console.log("       " + bold(h.varName) + dim("  in " + h.file));
    }
    console.log(dim("     Anything starting with NEXT_PUBLIC_ / VITE_ / REACT_APP_ is shipped to"));
    console.log(dim("     the browser where anyone can read it. Secrets must NOT use that prefix."));
    console.log(green("     FIX: ") + "Rename it without the public prefix and use it only on the server.");
    console.log("");
  }

  // ---- Result: .env committed ----
  if (env.isGitRepo && env.committed.length > 0) {
    redCount++;
    console.log("  " + bold("🔴 Your secrets file is uploaded to Git.") );
    console.log("     These files are tracked by git (so they may be on GitHub for anyone to see):");
    for (const f of env.committed) console.log("       " + bold(f));
    console.log(green("     FIX: ") + "Run: " + bold("git rm --cached " + env.committed.join(" ")));
    console.log(dim("       Add '.env' to your .gitignore, commit, then rotate every key inside it."));
    console.log("");
  } else if (env.isGitRepo && !env.gitignoreHasEnv && existsSync(join(ROOT, ".env"))) {
    yelCount++;
    console.log("  " + yellow("🟡 You have a .env file but it's not in .gitignore.") );
    console.log(green("     FIX: ") + "Add a line with '.env' to your .gitignore so you don't upload it by accident.");
    console.log("");
  }

  // ---- summary ----
  line();
  if (redCount === 0 && yelCount === 0) {
    console.log("  " + green(bold("✅ No leaks found.")) + " The big stuff looks safe. Ship it.");
    console.log(dim("  (This checks the most common holes, not every possible one.)"));
  } else {
    const parts = [];
    if (redCount) parts.push(red(bold(`${redCount} serious`)));
    if (yelCount) parts.push(yellow(`${yelCount} to look at`));
    console.log("  " + bold("Summary: ") + parts.join(", ") + ".");
    if (redCount) console.log("  " + red("Fix the 🔴 items before you put this online."));
  }
  line();
  console.log(dim("  vibesafe is free + open source. Star it / share it: github.com/matthew15allan/vibesafe"));
  console.log("");

  process.exitCode = redCount > 0 ? 1 : 0;
}

main().catch((e) => {
  console.error("vibesafe hit an error:", e?.message || e);
  process.exitCode = 0; // never block the user
});
