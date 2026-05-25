__VibeGuard__

Security Audit Tool for Vibe\-Coded Apps

Full Project Brief v2\.0  |  Build Roadmap  |  AI Architecture  |  Monetization

 

# __1\. What is VibeGuard?__

VibeGuard is a web\-based security audit tool built specifically for vibe\-coded apps ΓÇö applications created using AI coding assistants like Cursor, Copilot, Lovable, and Bolt\. These tools allow anyone to ship a product fast, but they routinely produce apps with severe, exploitable security vulnerabilities that the builder has no idea exist\.

__VibeGuard lets any user ΓÇö technical or not ΓÇö scan their app in one place and get a clear, actionable security report in 60 to 120 seconds\. No database credentials are ever required or accepted\.__

## __Three Core Problems VibeGuard Solves__

- RLS Misconfiguration ΓÇö Row\-Level Security policies in Supabase or Firebase are missing, wrong, or set to permissive defaults\. Any user can read or write any row in the database\.
- Exposed API Keys ΓÇö Secret keys for OpenAI, Stripe, AWS, and SendGrid are stored in NEXT\_PUBLIC\_ environment variables or imported directly in frontend code\. Visible in DevTools to anyone\.
- Missing Rate Limiting ΓÇö AI endpoints, payment routes, and API calls have no server\-side throttling\. Attackers bypass client\-side checks entirely and loop calls directly, generating massive bills\.

 

# __2\. Dual\-Layer Reporting ΓÇö Technical \+ Business Impact__

This is a core product decision that separates VibeGuard from every other security tool\. Every single finding is reported in two layers\. The technical layer is for developers who know what RLS means\. The business impact layer is for the non\-technical founder who shipped the app and needs to understand why this is an emergency in plain English\.

__Finding__

__Technical ΓÇö for developers__

__Business Impact ΓÇö for founders__

__RLS disabled on profiles table__

No USING clause in pg\_policies\. rowsecurity=false on table\.

Anyone on the internet can read every user email and personal data right now\. GDPR violation ΓÇö fines up to 20 million euros\.

__is\_premium on user\-editable table__

Privilege column on table with UPDATE granted to authenticated role\.

Any user can give themselves free Pro access in 30 seconds\. You are losing revenue right now if this app is live\.

__OpenAI key in JS bundle__

NEXT\_PUBLIC\_OPENAI\_API\_KEY detected in compiled chunk\.js at build time\.

Someone can steal this key and run it until your account is empty\. Real attacks have generated $50,000 bills overnight\.

__No rate limit on /api/generate__

20 of 20 rapid requests returned 200 OK\. No 429 response detected\.

A single attacker can loop your AI endpoint all night\. You will wake up to a bill you cannot recover\.

__Firebase allow read: if true__

allow read: if true detected in firestore\.rules on users collection\.

Every user document including private data is readable by anyone who knows your Firebase project ID, which is public\.

__JWT stored in localStorage__

localStorage\.setItem called with token value pattern in frontend code\.

If any user visits a malicious site, their login token can be stolen silently\. Standard attack every hacker knows\.

 

Rule: Every finding must answer two questions ΓÇö What is broken technically? AND What does this mean for my revenue, users, or legal standing? If a finding cannot answer both, it does not belong in the report\.

 

# __3\. How the Scanner Actually Works__

When a user submits a URL, VibeGuard launches a real Playwright headless Chromium browser session\. This is not simulated\. Playwright intercepts all network requests programmatically ΓÇö it is the exact equivalent of the Chrome DevTools Network tab, but fully automated by your backend\.

## __URL Scan ΓÇö 7 Real Steps__

__Step__

__What Playwright Does__

__What It Finds__

__Auth?__

__1__

Opens URL in headless Chromium\. Intercepts all network requests programmatically like Chrome DevTools Network tab\.

All JS bundle file URLs, API calls on page load, third\-party service calls

No

__2__

Downloads every \.js chunk file linked in the HTML source of the page\.

Full compiled frontend source including accidentally bundled secrets

No

__3__

Regex scans all JS files for key patterns: sk\-, pk\_live\_, AIza, AKIA, SG\., NEXT\_PUBLIC\_\*KEY\*

Exposed API keys for OpenAI, Stripe, AWS, SendGrid, Firebase, Google

No

__4__

Reads all HTTP response headers returned from the initial page load request\.

Open CORS wildcard, missing CSP header, no X\-Frame\-Options, no HTTPS redirect

No

__5__

Extracts all fetch\(\), axios\(\), supabase\.from\(\) calls via regex and AST parsing of bundle\.

Full map of every backend endpoint the frontend communicates with

No

__6__

Fires 20 rapid HTTP requests at each discovered endpoint without authentication\.

Whether rate limiting exists ΓÇö 20 responses of 200 OK means no throttle at all

No

__7 Γÿà__

If Supabase URL and anon key found in bundle: connects as anonymous user and queries discovered tables directly\.

CONFIRMED RLS status ΓÇö if data returns, RLS is definitively disabled\. No user credentials needed at all\.

No ΓÇö uses their own public key found inside their own bundle

 

Step 7 is the killer feature and is unique to VibeGuard\. Almost every vibe\-coded Supabase app exposes its anon key in the public JS bundle ΓÇö it is designed to be client\-side\. But if RLS is misconfigured, this same public key gives full read and write access to the entire database\. VibeGuard confirms this automatically using the key found inside their own code\. No credentials from the user are ever needed\.

 

## __Code and Schema Inputs ΓÇö 100% Safe Inputs Only__

*All inputs in this section are pure structure and logic\. There are no credentials, no real data rows, and nothing exploitable\. Security vulnerabilities live in configuration logic, not in data\. Every input listed below is genuinely safe to share\.*

__Input Type__

__What It Is ΓÇö Why It Is Safe__

__What AI Catches From It__

__RLS Policy SQL__

USING\(\) and WITH CHECK\(\) logic only ΓÇö pure rules, zero data\. Like sharing the rules of a lock, not the key\. Completely safe\.

USING\(true\) open reads, missing WITH CHECK on INSERT, no policy at all on sensitive tables, anon role getting access

__Firebase Security Rules__

Rules JSON or \.rules file ΓÇö logic only\. Often already publicly visible on GitHub repos anyway\.

allow read/write: if true, missing request\.auth checks, open collections, no user ownership validation anywhere

__CREATE TABLE schema__

Column names and types only ΓÇö no actual data rows ever\. Architects share schemas publicly in tech teams all the time\.

is\_premium/role/plan columns on user\-writable tables, missing user\_id foreign keys, sensitive data stored in wrong table

__GRANT statements__

Who can read and write which columns ΓÇö access control configuration, not data\. Safe to share\.

authenticated role with UPDATE on privilege columns, anon role with write access anywhere in the database

__API route code__

Handler logic showing auth checks and DB calls ΓÇö no secrets included, no data rows, just structure\.

Missing session check at route top, no input validation, unfiltered DB query without ownership filter applied

__Middleware code__

Route protection logic showing which paths require auth\. Pure structure, no credentials, no data\.

Unprotected /admin routes, missing auth before sensitive pages, internal APIs accidentally exposed publicly

__Env variable NAMES only__

Just the key names ΓÇö OPENAI\_API\_KEY is the name\. sk\-abc123 is the value, which is never accepted here\.

NEXT\_PUBLIC\_ prefix on secret keys, server\-only keys named in client config, wrong environment variable patterns

__package\.json dependencies__

Package names and versions ΓÇö already public in the vast majority of GitHub repos worldwide\.

Outdated packages with known CVEs, server\-only SDKs imported client\-side like stripe server SDK in browser

 

# __4\. AI Architecture ΓÇö Dual SLM Pipeline__

VibeGuard uses two small language models running locally via Ollama on your own machine\. No paid AI API is ever used\. No data leaves the machine\. The cost per scan for AI analysis is zero regardless of how many users you have\.

__Model__

__Job in VibeGuard__

__VRAM__

__Speed__

__Params__

__Qwen2\.5 Coder 3B__

Primary analysis engine ΓÇö code, SQL, RLS logic, schema patterns\. Code\-specialized training means it understands security patterns better than general models 3x its size\.

__~2\.0 GB__

35\-50 t/s

3B

__Phi\-3\.5 Mini__

Fix generation and plain\-English business impact writing\. Microsoft trained for reasoning and explanation ΓÇö better at structured narrative output than pure code models\.

__~2\.4 GB__

25\-35 t/s

3\.8B

 

## __How the Two Models Work Together__

Scan Pipeline:

  Step 1 ΓÇö Regex and AST engine  \(pure Python, no AI needed\)

    Finds ~80% of issues instantly: exposed keys, open rules, missing headers

    Output: structured list of raw findings with file locations

  Step 2 ΓÇö Qwen2\.5 Coder 3B

    Input:  raw finding \+ relevant code snippet

    Output: technical confirmation \+ confirmed severity \+ exact broken line

  Step 3 ΓÇö Phi\-3\.5 Mini  \(Qwen fully unloads first to free VRAM\)

    Input:  Qwen technical analysis output

    Output: plain\-English business impact \+ corrected fix code snippet

  Step 4 ΓÇö Report generator  \(pure Python, no AI\)

    Combines all outputs into structured JSON

    Renders as UI finding cards and downloadable PDF report

  Peak VRAM at any moment:  ~2\.5 GB  \(models never loaded simultaneously\)

  Total scan time on your hardware:  60 to 120 seconds

 

Hardware reality check: 16GB RAM \+ 4GB GPU\. Both models need ~4\.4GB total but load sequentially so peak VRAM stays at 2\.5GB\. Well within your available 3GB spare VRAM\. Your PC handles everything through Phase 8 with no cloud GPU needed\.

 

# __5\. Full Tech Stack__

__Layer__

__Tool__

__Purpose__

__Cost__

__Frontend__

__Next\.js 14__

React framework, app router, server components, streaming API routes

__Free__

__Frontend__

__Tailwind \+ shadcn/ui__

Styling and pre\-built accessible UI components

__Free__

__Frontend__

__Vercel__

Deploy frontend, zero config, free tier handles all early traffic

__Free tier__

__Backend__

__FastAPI \+ Python 3\.11__

Scanner engine, all analysis logic, REST API endpoints

__Free__

__Backend__

__Playwright__

Real headless Chromium ΓÇö network interception, bundle download

__Free__

__Backend__

__Redis__

Server\-side rate limiting per user, background job queue

__Free tier__

__Backend__

__Fly\.io__

Deploy FastAPI backend, no sleep, best free tier available

__Free tier__

__AI__

__Ollama__

Run SLMs locally, manage model loading and unloading automatically

__Free__

__AI__

__Qwen2\.5 Coder 3B__

Code, SQL, and security pattern analysis ΓÇö primary model

__Free__

__AI__

__Phi\-3\.5 Mini__

Fix code generation and business impact writing ΓÇö secondary model

__Free__

__Database__

__Supabase__

User accounts, scan history, plan and subscription storage

__Free tier__

__Auth__

__Supabase Auth__

Email plus Google OAuth login, session management in middleware

__Free__

__Payments__

__Stripe__

Subscription checkout, webhook\-driven plan management

__2\.9% per txn__

__Storage__

__Cloudflare R2__

Store generated PDF audit reports for user download

__Free tier__

 

# __6\. Monetization ΓÇö Three Tiers__

__STARTER ΓÇö Free__

ΓÇó URL scan ΓÇö fully automatic

ΓÇó Issue names and severity rating

ΓÇó Business impact shown for every finding

ΓÇó 3 scans per day limit

ΓÇó No AI fix code suggestions

ΓÇó No code or schema paste analysis

ΓÇó No PDF report export

__PRO ΓÇö $15 / month__

ΓÇó Everything in Free plan

ΓÇó Unlimited code and schema paste

ΓÇó Full finding details unlocked

__ΓÇó AI fix code per finding__

ΓÇó AI business impact text

ΓÇó PDF audit report export

ΓÇó Unlimited scans

__ΓÇó Continuous monitoring via GitHub__

__TEAM ΓÇö $49 / month__

ΓÇó Everything in Pro plan

ΓÇó Up to 10 projects or workspaces

ΓÇó White\-label PDF reports

ΓÇó Auto re\-scans on every git push

ΓÇó Slack and email vulnerability alerts

ΓÇó Priority support and onboarding

 

The upsell moment: A free user sees "4 critical issues found ΓÇö including one that could cost you $50,000 overnight\." Fix details and AI code are blurred behind an upgrade wall\. The user already knows the tool works\. One click to Pro\.

 

# __7\. Build Roadmap ΓÇö Phase by Phase__

*9 weeks from day 1 to first paying user\. Every phase is independently testable before moving on\. Do not skip phases\.*

__Phase 0__

__Environment Setup__

Day 1 ΓÇö 2 days

 

__Python 3\.11 \+ Node 20 \+ Git__

VS Code and Postman for testing\. All core tooling installed and verified\.

__Ollama and both models__

ollama pull qwen2\.5\-coder:3b and ollama pull phi3\.5 ΓÇö run both and verify output

__Monorepo folder structure__

/frontend for Next\.js and /backend for FastAPI and /ai for training workspace

__Supabase free project__

Create project, set up users and scans tables, note project URL and anon key

 

__Phase 1__

__URL Scanner Engine ΓÇö Core Free Tier Feature__

Week 1 ΓÇö 2 weeks

 

*Real Playwright browser session\. Real network interception\. Real findings returned\. This is not a simulation\.*

__FastAPI app skeleton__

Routes, CORS config, error handling, Pydantic request models, /health endpoint

__Playwright headless scanner__

Launch Chromium, navigate to URL, intercept all network requests as they happen

__JS bundle downloader__

Extract all \.js chunk file URLs from HTML source, download each, concat for scanning

__Secret key regex engine__

30\+ patterns: sk\-, pk\_live\_, AIza, AKIA, SG\., Bearer token, NEXT\_PUBLIC\_\*KEY\*

__HTTP header auditor__

Open CORS wildcard, missing CSP, no X\-Frame\-Options, missing HTTPS redirect enforcement

__Endpoint mapper__

AST and regex extraction of all fetch\(\), axios\(\), and supabase\.from\(\) calls in bundle

__Rate limit prober__

Fire 20 rapid requests at each endpoint ΓÇö flag any that return 200 OK on all 20

__Supabase anon RLS test__

If anon key found in bundle: connect as anonymous user, query tables, confirm RLS definitively

 

__Γ£ô  URL submitted ΓåÆ real JSON findings including live confirmed RLS status returned__

End of Week 2

 

__Phase 2__

__Code and Schema Analyzer__

Week 2 ΓÇö 1 week

 

__Code intake and language detection__

Accept pasted code, detect SQL/JS/TS/JSON, route to the correct analysis pipeline

__RLS SQL policy analyzer__

Parse USING\(\) clauses, detect USING\(true\), missing WITH CHECK on INSERT, zero policies

__Firebase security rules analyzer__

Detect allow read/write: if true, missing request\.auth, open collections with no owner check

__Schema privilege escalation detector__

Find is\_premium/role/plan columns on tables that also have authenticated user write access

__API route security checker__

Missing auth check at route top, no input validation, unfiltered DB query without ownership filter

__Env variable name auditor__

NEXT\_PUBLIC\_ on secret names, server\-only keys referenced in client\-side configuration files

 

__Γ£ô  Code pasted ΓåÆ structured findings with technical severity and source location__

End of Week 3

 

__Phase 3__

__AI Analysis Layer__

Week 3 ΓÇö 1 week

 

__Ollama HTTP client in FastAPI__

Call localhost:11434 API, handle streaming token responses, model swap logic between Qwen and Phi

__Qwen security analysis prompt__

System: senior security engineer\. Input: finding plus code snippet\. Output: technical confirmation\.

__Phi fix and impact prompt__

Input: Qwen output\. Output: plain\-English business impact statement plus corrected fix code\.

__Sequential model pipeline__

Qwen runs, receives SIGTERM, fully unloads VRAM\. Then Phi loads and runs\. Peak stays under 2\.5GB\.

__Server\-sent events streaming__

FastAPI streams Phi output token by token via SSE\. Feels live and responsive even at 90 seconds\.

 

__Γ£ô  Finding in ΓåÆ technical analysis \+ business impact \+ fix code all generated__

End of Week 4

 

__Phase 4__

__Frontend UI__

Week 4 ΓÇö 1 week

 

__Next\.js app scaffold__

App router setup, Tailwind CSS, shadcn/ui components\. Landing, /audit, and /dashboard routes\.

__Audit input form__

URL field at top, tabbed code paste area with tabs for RLS, Firebase, Schema, API, Middleware, Env

__Live progress stepper__

Shows each scan step as it executes: Fetching bundle\.\.\. Scanning keys\.\.\. Running AI analysis\.\.\.

__Results page with dual layer__

Each finding card: technical detail block on top, plain\-English business impact block below it

__Upsell blur gate for free tier__

Free users see issue count and business impact teaser only\. Fix code and full details are blurred\.

 

__Γ£ô  End\-to\-end working: URL in ΓåÆ live progress steps ΓåÆ dual\-layer results page displayed__

End of Week 5

 

__Phase 5__

__Auth and Plan Gating__

Week 5 ΓÇö 1 week

 

__Supabase Auth setup__

Email login and Google OAuth\. Next\.js middleware automatically protects all dashboard routes\.

__Scan history dashboard__

Every completed scan saved to DB linked to user ID\. Past audits shown with scores and dates\.

__Plan gating middleware in FastAPI__

Check user plan on every API request\. Free: 3 scans per day, no AI fixes, no schema paste input\.

__Redis server\-side rate limiter__

Rate limit keyed per user ID in Redis\. Prevents any abuse of the free tier scanning quota\.

 

__Phase 6__

__Payments and PDF Report__

Week 6 ΓÇö 1 week

 

__Stripe subscription checkout__

Create Pro and Team subscription products in Stripe\. Test mode first, live mode after full QA\.

__Stripe webhook listener__

payment\_succeeded and subscription\_deleted events instantly update user plan in Supabase\.

__PDF report with ReportLab__

Pro feature\. Full audit report: all findings with both layers, fix code, risk score, charts\.

__Billing and plan dashboard__

Show current plan, scans used this month, upgrade or cancel button, link to Stripe portal\.

 

__Γ£ô  First real paying user is possible from this point forward__

End of Week 7

 

__Phase 7__

__Continuous Monitoring ΓÇö Pro and Team Feature__

Week 7 ΓÇö 1 week

 

*This converts VibeGuard from a one\-time audit tool into a recurring subscription product\. Every time a vibe coder ships an update using Cursor or Lovable, new vulnerabilities can appear\. Continuous monitoring catches them automatically without any manual action\.*

__GitHub OAuth integration__

User authenticates GitHub and connects their repository\. VibeGuard receives push webhook events\.

__Auto re\-scan triggered on push__

Full scan runs automatically within 60 seconds of each new commit being pushed to main branch\.

__Delta detection ΓÇö new findings only__

Compares with previous scan\. Only alerts on NEW findings introduced by the latest commit\.

__Slack and email alert delivery__

Message format: New critical issue in your last deploy ΓÇö exposed API key detected in bundle\.js

 

__Γ£ô  Users alerted automatically whenever a new deploy introduces a security vulnerability__

End of Week 8

 

__Phase 8__

__Deploy and Product Launch__

Week 8 ΓÇö 1 week

 

__Frontend to Vercel__

Push repo to GitHub, connect to Vercel, add custom domain\. Free tier handles all early traffic\.

__Backend to Fly\.io__

Write Dockerfile and fly\.toml config file\. One command: fly deploy\. Free tier, never sleeps\.

__Ollama stays on your PC__

Keep Ollama running locally\. Backend reaches it via Cloudflare Tunnel\. Move to VPS at $500 MRR\.

__Launch on key channels__

Product Hunt launch day\. Post on r/SideProject, r/cybersecurity, IndieHackers, Cursor Discord\.

 

Positioning is everything: Do NOT launch as a security scanner\. Launch as the security layer for Cursor and Lovable apps\. That exact phrasing matches what your audience searches, creates an immediate emotional connection, and has zero direct competition in the market today\.

 

__Phase 9__

__Fine\-Tune Your Own AI Model \(Post\-Revenue Only\)__

Week 10 ΓÇö 4 weeks

 

*Only begin this phase after you have paying users and real scan data\. Your anonymized scan results are proprietary training data that no competitor can replicate\.*

__Collect dataset from real scans__

500 to 1000 examples: vulnerable code input \+ correct analysis \+ fix code\. Anonymized real output\.

__Format as JSONL instruction pairs__

Each row: system prompt \+ vulnerable code input \+ expected analysis and fix output\.

__QLoRA fine\-tune on your own PC__

Use LlamaFactory with QLoRA adapter training\. Fits in 3GB VRAM \+ 16GB RAM\. Takes 2\-4 hours\.

__Evaluate and deploy if better__

Compare fine\-tuned model vs base Qwen on 50 held\-out examples\. Deploy if win rate exceeds 60%\.

 

__Γ£ô  VibeGuard now runs its own proprietary security\-specialized AI model__

Week 14

 

# __8\. Non\-Negotiable Product Rules__

__We NEVER do this__

__We ALWAYS do this instead__

Accept database credentials, service role keys, or private keys of any kind

Use Supabase anon key found in their own JS bundle ΓÇö no user credentials ever needed

Accept actual \.env values, real secrets, or real data rows of any kind

Env variable NAMES only ΓÇö split on equals sign and discard everything after it

Store or log any code snippets or pastes after analysis session ends

Process everything in memory only, discard immediately after scan completes

Load both AI models at the same time ΓÇö would exceed available VRAM

Sequential pipeline only: Qwen runs and fully unloads, then Phi loads and runs

Use paid AI APIs like OpenAI or Anthropic ΓÇö cost scales with every scan

Local Ollama only ΓÇö zero marginal cost per scan, fully private, nothing leaves machine

Show only technical jargon ΓÇö non\-technical founders cannot act on it alone

Every finding has both a technical layer for devs AND a business impact layer for founders

Position product as a security scanner ΓÇö crowded enterprise\-facing segment

Position as the security layer for Cursor and Lovable apps ΓÇö zero direct competitors today

 

# __9\. One\-Page Summary ΓÇö Send This to Anyone__

__Product name__

VibeGuard ΓÇö security audit tool for vibe\-coded apps

__Core problem__

Vibe\-coded apps ship with open databases, exposed API keys, and no rate limiting on critical endpoints

__Target users__

Non\-technical founders, indie hackers, junior developers using Cursor, Lovable, Bolt, or Copilot

__How it works__

URL plus optional code and schema paste ΓåÆ 60\-120 seconds ΓåÆ risk score \+ findings \+ AI fixes

__Killer feature__

Finds Supabase anon key in JS bundle then queries the database as an anonymous user to confirm RLS is off\. Zero credentials from user\.

__Dual\-layer reports__

Technical description for developers AND plain\-English business impact for founders ΓÇö both shown on every single finding

__Safe inputs only__

RLS SQL, Firebase rules, CREATE TABLE schema, API routes, middleware, env variable names ΓÇö nothing exploitable accepted ever

__AI architecture__

Qwen2\.5 Coder 3B for analysis \+ Phi\-3\.5 Mini for fix generation\. Sequential via Ollama\. Zero API cost per scan\.

__Hardware needed__

16GB RAM plus 4GB GPU\. Models load sequentially so peak VRAM stays at 2\.5GB\. Your PC is enough for all phases\.

__Backend deployment__

FastAPI plus Playwright on Fly\.io free tier

__Frontend deployment__

Next\.js 14 on Vercel free tier

__Revenue model__

Free URL scan only ΓåÆ Pro $15 per month with AI fixes and schema ΓåÆ Team $49 per month with monitoring and alerts

__Key differentiator__

Only tool positioned for vibe coders\. Business\-language reports\. No credential risk\. Free local AI\. Continuous monitoring\.

__Launch target__

Week 9 from start\. Product Hunt plus Cursor and Lovable communities\. 53 Pro users equals $795 MRR\.

__Phase 9 ΓÇö moat__

QLoRA fine\-tune on real anonymized scan data on your PC\. Proprietary dataset becomes permanent competitive advantage\.

 

__Build Phase 1 first\. URL scanner only\.__

A working scanner with no UI beats a beautiful UI with no scanner\. Get real findings from a real URL before touching anything else\.

