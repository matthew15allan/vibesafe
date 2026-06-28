#!/usr/bin/env node
/*
 * vibesafe — run this before you ship your AI-built app.
 *
 * Checks the things that most often leak a vibe-coded app's data:
 *   1. Secret keys left in your code (Stripe, OpenAI, Supabase service key, etc.)
 *   2. Your .env (passwords/keys file) accidentally uploaded to Git
 *   3. Your Supabase database left open to the whole internet (RLS off)
 *   4. Your Firebase database left open to the whole internet
 *
 * Zero dependencies. Reads your project, never changes it, never sends your code anywhere.
 * The only network calls go straight to YOUR database to test if it's open.
 */

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, extname, basename } from "node:path";
import { execSync } from "node:child_process";

// ---------- color (no deps) ----------
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = (s) => c("31", s);
const yellow = (s) => c("33", s);
const green = (s) => c("32", s);
const bold = (s) => c("1", s);
const dim = (s) => c("2", s);
const cyan = (s) => c("36", s);

const ROOT = process.cwd();

// ---------- file walking ----------
const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", ".nuxt", "out",
  ".vercel", ".netlify", "coverage", ".cache", ".turbo", "vendor",
  ".expo", "ios", "android", ".svelte-kit", "__pycache__",
]);
const SCAN_EXT = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro", ".mjs", ".cjs",
  ".html", ".env", ".json", ".py", ".rb", ".go", ".php", ".txt", ".yml", ".yaml",
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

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
        try { if (statSync(full).size <= MAX_FILE_BYTES) files.push(full); } catch { /* ignore */ }
      }
    }
  }
  return files;
}

// ---------- helpers: placeholders + masking + line numbers ----------
function isPlaceholder(tok) {
  const low = tok.toLowerCase();
  const bad = ["xxx", "your", "example", "placeholder", "changeme", "change_me",
    "replace", "dummy", "sample", "here", "redacted", "123456789", "abcdefghij",
    "test_key", "fake", "mykey", "my_key", "todo", "000000", "aaaa", "<", ">", "{{", "}}"];
  if (bad.some((b) => low.includes(b))) return true;
  const uniq = new Set(tok.replace(/[^a-z0-9]/gi, "")).size;
  if (uniq < 6) return true; // very low variety = not a real key
  return false;
}
function mask(s) {
  if (s.length <= 12) return s.slice(0, 3) + "…";
  return s.slice(0, 7) + "…" + s.slice(-3);
}
function lineOf(text, index) {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text[i] === "\n") n++;
  return n;
}

// ---------- secret patterns ----------
const SECRET_PATTERNS = [
  { name: "Stripe secret key", re: /sk_live_[0-9a-zA-Z]{16,}/g, sev: "red",
    why: "Your LIVE Stripe key. Anyone who finds it can charge cards and move your money." },
  { name: "Stripe test secret key", re: /sk_test_[0-9a-zA-Z]{16,}/g, sev: "yellow",
    why: "A Stripe test key. Not live money, but it shouldn't be public." },
  { name: "Stripe restricted key", re: /rk_live_[0-9a-zA-Z]{16,}/g, sev: "red",
    why: "A live Stripe restricted key. Should never be public." },
  { name: "OpenAI API key", re: /sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}/g, sev: "red",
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
  { name: "Private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, sev: "red",
    why: "A private key is sitting in your code. These must stay secret, always." },
  { name: "Supabase secret key", re: /sb_secret_[A-Za-z0-9_]{20,}/g, sev: "red",
    why: "Your Supabase secret key. It bypasses all security rules — it must never be in client code." },
];

function findServiceRoleKeys(text) {
  const hits = [];
  const jwtRe = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}/g;
  let m;
  while ((m = jwtRe.exec(text)) !== null) {
    try {
      const payload = JSON.parse(Buffer.from(m[0].split(".")[1], "base64").toString("utf8"));
      if (payload && payload.role === "service_role") hits.push({ token: m[0], line: lineOf(text, m.index) });
    } catch { /* not a readable jwt */ }
  }
  return hits;
}

function findSupabaseCreds(allText) {
  const urlMatch = allText.match(/https:\/\/([a-z0-9]{16,})\.supabase\.co/);
  let url = urlMatch ? `https://${urlMatch[1]}.supabase.co` : null;
  let anonKey = null;
  const jwtRe = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}/g;
  let m;
  while ((m = jwtRe.exec(allText)) !== null) {
    try {
      const payload = JSON.parse(Buffer.from(m[0].split(".")[1], "base64").toString("utf8"));
      if (payload && payload.role === "anon") {
        anonKey = m[0];
        if (!url && payload.ref) url = `https://${payload.ref}.supabase.co`;
        break;
      }
    } catch { /* skip */ }
  }
  // New Supabase key format (sb_publishable_...) used by projects created in 2025+.
  if (!anonKey) {
    const pub = allText.match(/sb_publishable_[A-Za-z0-9_]{20,}/);
    if (pub) anonKey = pub[0];
  }
  return { url, anonKey };
}

// ---------- scan files for secrets ----------
function scanForSecrets(files) {
  const publicTrap = /(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|STRIPE_SECRET|API_KEY|TOKEN|PASSWORD)[A-Z0-9_]*/g;
  let allText = "";
  const secretHits = [];     // {file,name,why,sev,line,masked}
  const publicTrapHits = []; // {file,varName,line}
  const serviceRoleHits = [];// {file,line}

  for (const f of files) {
    let text;
    try { text = readFileSync(f, "utf8"); } catch { continue; }
    allText += "\n" + text;
    const rel = relative(ROOT, f);

    // .env is the CORRECT place for secrets — don't flag keys inside it as "leaked in code".
    // The real .env risk (being committed to git) is handled separately.
    const isEnvFile = basename(f) === ".env" || basename(f).startsWith(".env");
    if (isEnvFile) continue;

    for (const p of SECRET_PATTERNS) {
      p.re.lastIndex = 0;
      let m;
      while ((m = p.re.exec(text)) !== null) {
        if (isPlaceholder(m[0])) continue; // skip fake/example keys
        secretHits.push({ file: rel, name: p.name, why: p.why, sev: p.sev, line: lineOf(text, m.index), masked: mask(m[0]) });
      }
    }
    for (const s of findServiceRoleKeys(text)) serviceRoleHits.push({ file: rel, line: s.line });

    publicTrap.lastIndex = 0;
    let pm;
    while ((pm = publicTrap.exec(text)) !== null) publicTrapHits.push({ file: rel, varName: pm[0], line: lineOf(text, pm.index) });
  }
  return { allText, secretHits, publicTrapHits, serviceRoleHits };
}

// ---------- .env committed? ----------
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

// ---------- Supabase open? ----------
async function checkSupabaseOpen(url, anonKey) {
  if (!url || !anonKey) return { tested: false };
  if (typeof fetch !== "function") return { tested: false, reason: "node-too-old" };
  // JWT keys go in both apikey and Authorization; new sb_publishable_ keys authenticate via apikey alone.
  const isJwt = anonKey.startsWith("eyJ");
  const headers = isJwt ? { apikey: anonKey, Authorization: `Bearer ${anonKey}` } : { apikey: anonKey };
  const tables = new Set();

  // 1) Try the schema-listing endpoint (works with legacy anon JWT keys).
  try {
    const res = await fetch(`${url}/rest/v1/`, { headers });
    if (res.ok) {
      const spec = await res.json();
      if (spec && spec.definitions) Object.keys(spec.definitions).forEach((t) => tables.add(t));
      else if (spec && spec.paths) Object.keys(spec.paths).map((p) => p.replace(/^\//, "")).forEach((t) => { if (t && !t.startsWith("rpc")) tables.add(t); });
    }
  } catch {
    return { tested: false, reason: "no-network" };
  }

  // 2) Also probe common table names directly. The new sb_publishable_ keys can't list the
  //    schema, so this is the only way to find exposed tables with them.
  const COMMON = ["profiles", "users", "user", "accounts", "account", "customers", "clients",
    "contacts", "leads", "subscribers", "members", "posts", "comments", "messages", "chats",
    "conversations", "todos", "tasks", "notes", "orders", "payments", "invoices", "transactions",
    "products", "items", "bookings", "reservations", "appointments", "reviews", "feedback",
    "waitlist", "emails", "submissions", "forms", "files", "documents", "events", "settings",
    "teams", "organizations", "projects", "tickets", "data"];
  COMMON.forEach((t) => tables.add(t));

  const list = [...tables].filter((t) => t && !t.includes("{") && t !== "rpc");
  const exposed = [];
  let empties = 0, alive = 0;
  for (const t of list.slice(0, 70)) {
    try {
      const res = await fetch(`${url}/rest/v1/${encodeURIComponent(t)}?select=*&limit=1`, { headers });
      if (res.status === 200) {
        alive++;
        const rows = await res.json();
        if (Array.isArray(rows) && rows.length > 0) exposed.push({ table: t, sampleCols: Object.keys(rows[0]).slice(0, 6) });
        else empties++; // exists + readable but empty (or RLS-filtered) — can't tell apart
      }
      // 404/400 = table doesn't exist; 401/403 = protected — skip
    } catch { /* skip */ }
  }
  return { tested: true, exposed, empties, foundTables: alive > 0 };
}

// ---------- Firebase open? ----------
async function checkFirebaseOpen(allText) {
  const usesFirebase = /firebase/i.test(allText) || /firestore/i.test(allText);
  if (!usesFirebase) return { used: false };
  if (typeof fetch !== "function") return { used: true, rtdb: { tested: false }, usesFirestore: /firestore/i.test(allText) };

  const m = allText.match(/https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)/i);
  let rtdb = null;
  if (m) {
    const url = m[0];
    try {
      const res = await fetch(`${url}/.json?shallow=true`);
      if (res.ok) {
        const data = await res.json();
        if (data && typeof data === "object" && Object.keys(data).length > 0) rtdb = { open: true, url, keys: Object.keys(data).slice(0, 6) };
        else rtdb = { open: false, url }; // null/empty
      } else {
        rtdb = { open: false, url, denied: true }; // permission denied = good
      }
    } catch { rtdb = { tested: false, url }; }
  }
  const usesFirestore = /firestore/i.test(allText);
  return { used: true, rtdb, usesFirestore };
}

// ---------- report ----------
function line() { console.log(dim("─".repeat(60))); }

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.log(`
${bold("vibesafe")} — run this before you ship your AI-built app.

Usage:
  npx vibesafe            run all checks in the current folder
  npx vibesafe --help     show this help

Checks for: leaked secret keys, an uploaded .env file, and a Supabase
or Firebase database left open to the internet. Never changes your code,
never sends your code anywhere.
`);
    return;
  }

  console.log("");
  console.log(bold(cyan("  vibesafe")) + dim("  — checking your app before you ship it…"));
  console.log(dim("  (reads your project, changes nothing, sends nothing)"));
  console.log("");

  const files = walk(ROOT);
  let { allText, secretHits, publicTrapHits, serviceRoleHits } = scanForSecrets(files);
  const env = checkEnvCommitted();
  const { url, anonKey } = findSupabaseCreds(allText);
  const supa = await checkSupabaseOpen(url, anonKey);
  const fb = await checkFirebaseOpen(allText);

  // Firebase WEB api keys (AIza...) are public by design — don't cry wolf about them.
  if (fb.used) secretHits = secretHits.filter((h) => h.name !== "Google API key");

  let redCount = 0, yelCount = 0;
  const todo = []; // ordered "fix this first" list

  // ---- open Supabase database ----
  if (supa.tested && supa.exposed && supa.exposed.length > 0) {
    redCount++;
    todo.push("Turn on Row Level Security (RLS) for your exposed Supabase tables.");
    console.log("  " + bold("🔴 Anyone on the internet can read your database right now."));
    console.log("     Using only your PUBLIC key (no login), this tool just read real rows from:");
    for (const e of supa.exposed) console.log("       " + bold(e.table) + dim(`  (columns: ${e.sampleCols.join(", ")}${e.sampleCols.length >= 6 ? ", …" : ""})`));
    console.log("     " + dim("If a table is meant to be public (like blog posts) that's fine — but"));
    console.log("     " + dim("anything with user data needs to be locked down."));
    console.log(green("     FIX: ") + "Supabase → turn on RLS for these tables, then add a policy so each");
    console.log(dim("       user only sees their own rows."));
    console.log("");
  } else if (supa.tested && supa.foundTables) {
    console.log("  " + green("🟢 Good sign: your Supabase tables didn't hand data to the public key."));
    if (supa.empties > 0) console.log(dim(`     (Note: ${supa.empties} table(s) were empty, so I couldn't fully confirm them — make sure RLS is on for those too.)`));
    console.log("");
  } else if (url && !supa.tested) {
    yelCount++;
    todo.push("Confirm Row Level Security (RLS) is ON for every Supabase table.");
    console.log("  " + yellow("🟡 You use Supabase, but I couldn't test it from here."));
    console.log(dim("     Make sure Row Level Security (RLS) is ON for every table before you ship."));
    console.log("");
  }

  // ---- open Firebase database ----
  if (fb.used && fb.rtdb && fb.rtdb.open) {
    redCount++;
    todo.push("Lock down your Firebase Realtime Database rules (it's wide open).");
    console.log("  " + bold("🔴 Your Firebase database is open to the whole internet."));
    console.log("     Without logging in, this tool just read your data at:");
    console.log("       " + bold(fb.rtdb.url) + dim(fb.rtdb.keys && fb.rtdb.keys.length ? `  (top sections: ${fb.rtdb.keys.join(", ")})` : ""));
    console.log(green("     FIX: ") + "Firebase Console → Realtime Database → Rules → require auth");
    console.log(dim("       (change \".read\"/\".write\": true to require request.auth)."));
    console.log("");
  } else if (fb.used && fb.usesFirestore) {
    yelCount++;
    todo.push("Check your Firestore security rules aren't in open/test mode.");
    console.log("  " + yellow("🟡 You use Firebase/Firestore — I can't test its rules from here."));
    console.log(dim("     Make sure your rules aren't still in \"test mode\" (open to everyone)."));
    console.log(green("     FIX: ") + "Firebase Console → Firestore → Rules → require request.auth.");
    console.log("");
  }

  // ---- service_role key in code ----
  if (serviceRoleHits.length > 0) {
    redCount++;
    todo.push("Remove your Supabase service (god-mode) key from client code and rotate it.");
    console.log("  " + bold("🔴 Your Supabase SERVICE key (god-mode) is in your code."));
    console.log("     This key ignores ALL security rules. If it ships to the browser, anyone");
    console.log("     can read and delete everything.");
    for (const h of serviceRoleHits) console.log(dim(`     in ${h.file}:${h.line}`));
    console.log(green("     FIX: ") + "Use it ONLY on a server, never in frontend code. Then rotate it in");
    console.log(dim("       Supabase → Settings → API (the old one is burned)."));
    console.log("");
  }

  // ---- leaked secrets ----
  if (secretHits.length > 0) {
    const reds = secretHits.filter((h) => h.sev === "red");
    const yels = secretHits.filter((h) => h.sev === "yellow");
    if (reds.length) { redCount++; todo.push("Remove leaked secret keys from your code and rotate them."); }
    if (yels.length) yelCount++;
    console.log("  " + bold((reds.length ? "🔴" : "🟡") + " Secret keys found in your code."));
    const seen = new Set();
    for (const h of secretHits) {
      const k = h.name + h.file + h.line;
      if (seen.has(k)) continue; seen.add(k);
      const label = h.sev === "red" ? bold(h.name) : h.name;
      console.log("       " + label + dim(`  ${h.file}:${h.line}  (${h.masked})`));
      console.log(dim("         " + h.why));
    }
    console.log(green("     FIX: ") + "Move these into environment variables (a .env file), never in code.");
    console.log(dim("       Then rotate each key — once it's been in code, treat it as burned."));
    console.log("");
  }

  // ---- NEXT_PUBLIC trap ----
  if (publicTrapHits.length > 0) {
    yelCount++;
    todo.push("Rename any NEXT_PUBLIC_/VITE_ secret so it isn't shipped to the browser.");
    const seen = new Set();
    console.log("  " + yellow("🟡 A secret may be exposed to the browser via a PUBLIC variable."));
    for (const h of publicTrapHits) {
      const k = h.varName + h.file + h.line; if (seen.has(k)) continue; seen.add(k);
      console.log("       " + bold(h.varName) + dim(`  ${h.file}:${h.line}`));
    }
    console.log(dim("     Anything starting with NEXT_PUBLIC_ / VITE_ / REACT_APP_ is shipped to"));
    console.log(dim("     the browser where anyone can read it. Secrets must NOT use that prefix."));
    console.log(green("     FIX: ") + "Rename it without the public prefix and use it only on the server.");
    console.log("");
  }

  // ---- .env committed ----
  if (env.isGitRepo && env.committed.length > 0) {
    redCount++;
    todo.push("Stop tracking your .env file in git and rotate the keys inside it.");
    console.log("  " + bold("🔴 Your secrets file is uploaded to Git."));
    console.log("     Tracked by git (so it may be on GitHub for anyone to see):");
    for (const f of env.committed) console.log("       " + bold(f));
    console.log(green("     FIX: ") + "Run: " + bold("git rm --cached " + env.committed.join(" ")));
    console.log(dim("       Add '.env' to .gitignore, commit, then rotate every key inside it."));
    console.log("");
  } else if (env.isGitRepo && !env.gitignoreHasEnv && existsSync(join(ROOT, ".env"))) {
    yelCount++;
    todo.push("Add '.env' to your .gitignore so you don't upload it by accident.");
    console.log("  " + yellow("🟡 You have a .env file but it's not in .gitignore."));
    console.log(green("     FIX: ") + "Add a line with '.env' to your .gitignore.");
    console.log("");
  }

  // ---- summary + fix-this-first ----
  line();
  if (redCount === 0 && yelCount === 0) {
    console.log("  " + green(bold("✅ No leaks found.")) + " The big stuff looks safe.");
    console.log(dim("  (Checks the most common holes, not every possible one — not a full audit.)"));
  } else {
    const parts = [];
    if (redCount) parts.push(red(bold(`${redCount} serious`)));
    if (yelCount) parts.push(yellow(`${yelCount} to look at`));
    console.log("  " + bold("Summary: ") + parts.join(", ") + ".");
    console.log("");
    console.log("  " + bold("Fix these first:"));
    todo.forEach((t, i) => console.log("    " + bold((i + 1) + ".") + " " + t));
  }
  line();
  console.log(dim("  Free + open source. Star it / share it: github.com/matthew15allan/vibesafe"));
  console.log("");
  process.exitCode = redCount > 0 ? 1 : 0;
}

main().catch((e) => {
  console.error("vibesafe hit an error:", e?.message || e);
  process.exitCode = 0; // never block the user
});
