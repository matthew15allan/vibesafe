# vibesafe

**Run this before you ship your AI-built app. It finds the security holes that leak your users' data — in plain English, with the exact fix.**

You built an app with Lovable, Bolt, Cursor, Replit, v0, or Claude. It works. But these tools leave the door open by default, and most people don't find out until their data is already on the internet.

- An audit of 50 Lovable apps found **89% had their database wide open** — any logged-in user could read everyone else's data.
- Real apps have leaked **millions of keys and tens of thousands of user emails** from a single setting being off.

`vibesafe` checks the three things that cause this, in 30 seconds, before you launch.

## Use it

No install. In your project folder, run:

```bash
npx vibesafe
```

That's it. It reads your project, **changes nothing, and sends your code nowhere.**

## What it checks

1. **🔴 Is your database open to the world?**
   If you use **Supabase or Firebase**, it tests — using only your *public* key, the same way a stranger could — whether your database actually hands back real data with no login. If it does, anyone can read your users' info right now. It tells you exactly what's exposed and how to lock it.

2. **🔴 Are your secret keys exposed?**
   Scans your code for keys that should never be visible — Stripe, OpenAI, Anthropic, AWS, GitHub, your Supabase service ("god-mode") key, private keys. Including the classic trap where an AI tool tells you to use a `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` name that quietly ships your secret to the browser.

3. **🔴 Did you accidentally upload your secrets file?**
   Checks whether your `.env` (the file holding your keys and passwords) is committed to git, where it can end up public on GitHub.

You get a plain-English report:

```
🔴 Anyone on the internet can read your database right now.
   Using only the public key, this tool just read real rows from:
     profiles  (columns: id, email, full_name, …)
   FIX: Turn on Row Level Security (RLS) for these tables in Supabase.

🔴 Secret keys found in your code.
     Stripe secret key  in src/api.js
   FIX: Move these into environment variables, never in code. Then rotate them.

Summary: 2 serious. Fix the 🔴 items before you put this online.
```

## Why it exists

The AI app builders are amazing at the first 90% — making something that works. They leave the last, scariest 10% (is it safe to put online?) to you, and you might not even know to ask. There was no dead-simple tool that just *tells you*, in words a non-coder understands. So this is that tool, and it's free.

## Honest limits

- This catches the **most common, highest-damage** holes. It is not a full security audit, and a clean result is not a guarantee.
- The database test only runs if it can find your Supabase URL and public key in the project. It only ever talks to *your* Supabase, never anywhere else.
- It never modifies your code and never uploads anything.

## Contributing

Found a leak pattern it misses? Open an issue or a pull request — that's exactly how this gets better. New secret patterns and new platform checks (Firebase, etc.) are very welcome.

MIT licensed. Free forever.
