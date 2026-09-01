import { useState } from "react";
import { Link } from "react-router-dom";
import { ArrowLeft, ShieldCheck } from "lucide-react";

interface QA {
  q: string;
  a: string;
}

interface QAGroup {
  title: string;
  items: QA[];
}

const STACK: { layer: string; tech: string; why: string }[] = [
  { layer: "Frontend", tech: "React + TypeScript + Vite", why: "Component-based SPA, type safety catches bugs before runtime, Vite gives near-instant dev reloads." },
  { layer: "Routing", tech: "React Router", why: "Client-side navigation plus a protected-route pattern for pages that require login." },
  { layer: "Styling", tech: "Tailwind CSS", why: "Fast, consistent styling without hand-writing a separate CSS file per component." },
  { layer: "Backend", tech: "Node.js + Express", why: "Lightweight, huge middleware ecosystem, same language as the frontend." },
  { layer: "Database", tech: "MongoDB + Mongoose", why: "Schema flexibility fit an evolving scan-result shape well; documents map naturally onto the JSON the API returns." },
  { layer: "Auth", tech: "JWT + bcryptjs", why: "JWT is stateless; bcrypt is the standard slow hash for password storage." },
  { layer: "ML service", tech: "Python + FastAPI", why: "Python owns the ML ecosystem; FastAPI gives automatic request validation and is fast to serve with." },
  { layer: "ML model", tech: "scikit-learn RandomForestClassifier", why: "Handles non-linear feature interactions, needs no feature scaling, gives interpretable feature importances." },
  { layer: "Model storage", tech: "joblib", why: "Serializes the trained model so it loads once at startup, never retrains per request." },
  { layer: "HTML parsing", tech: "Cheerio", why: "Parses a scanned page's markup statically — never executes any JavaScript from the page being scanned." },
  { layer: "Security middleware", tech: "Helmet, CORS, express-rate-limit", why: "Standard HTTP security headers, origin restriction, and abuse throttling." },
  { layer: "Extension", tech: "Chrome Manifest V3", why: "The current Chrome extension standard — Manifest V2 is deprecated." },
];

const FLOW: string[] = [
  "Input validation — the submitted string is normalized into a real URL; anything that isn't http/https is rejected immediately.",
  "URL analysis (no network) — length, hyphens, punycode, suspicious keywords, TLD reputation, IP-as-host, and more.",
  "Domain analysis — DNS resolution and a best-effort WHOIS lookup for registrar/domain age.",
  "Content analysis — the page is fetched with SSRF protections and parsed with Cheerio, never executing any script from the page.",
  "ML prediction — the URL is sent to the Python service for a Random Forest prediction; falls back to a local heuristic if unreachable.",
  "Risk blending — ML probability and heuristic scores combine into one 0–100 risk score and a LOW/MEDIUM/HIGH/CRITICAL level.",
  "Response + optional save — the report returns to the caller; if logged in, the scan is also saved to that user's history.",
];

const DECISIONS: QA[] = [
  {
    q: "Why blend a rule-based heuristic score with the ML model instead of trusting the model alone?",
    a: "Resilience and correction. If the ML service is down, the heuristic still gives a real answer instead of the whole scan failing. It also acts as a corroborating signal — the ML model alone occasionally flagged well-known legitimate sites; the blended score is more stable.",
  },
  {
    q: 'Why class_weight=None instead of "balanced" for the Random Forest?',
    a: 'The dataset is ~84% legitimate / 16% phishing. "balanced" pushed recall up but tanked precision so badly that the model flagged sites like Google and GitHub as phishing in real-world testing. Precision matters more here — a tool that cries wolf on legitimate sites loses user trust fast.',
  },
  {
    q: "Why does core scanning keep working even if MongoDB or the ML service is down?",
    a: "A phishing checker that goes fully offline because an optional dependency is unavailable is worse than one that degrades gracefully. Only the features that genuinely need that dependency (login, scan history) fail — the scan itself never does.",
  },
  {
    q: 'Why can\'t the "Add Extension" button install the extension with one click?',
    a: "Chrome deliberately gives no API for a webpage to install a browser extension — otherwise any website could silently inject extensions into a visitor's browser. A real one-click install only exists on the Chrome Web Store's own listing page.",
  },
];

const QA_GROUPS: QAGroup[] = [
  {
    title: "General / Architecture",
    items: [
      { q: "What problem does this project solve?", a: "It checks whether a URL is likely to be a phishing site, combining lexical/domain/content heuristics with a machine-learning classifier, and gives the user a clear risk score, a verdict, and the specific reasons behind it — from a web app or directly from a Chrome extension." },
      { q: "Why split this into four separate services instead of one monolith?", a: "Separation of concerns and language fit: Python owns the ML ecosystem, Node is a natural API gateway, React for the UI, and the extension has to be a browser extension by definition. The ML model can be retrained/swapped without touching the API, which keeps running even if the ML service is temporarily down." },
      { q: "What happens if the ML service is unreachable?", a: "The Node backend catches the failed request and falls back to a local rule-based heuristic score instead of failing the scan. The response marks this explicitly with isFallback: true." },
      { q: "What happens if MongoDB is unreachable?", a: "Scanning itself is unaffected — it doesn't depend on the database. Only routes that genuinely need it (login, register, history) respond with a clear 503 instead of hanging." },
      { q: "Walk through what happens end-to-end when a user scans a URL.", a: "Frontend/extension sends POST /api/scan → Node validates and normalizes the URL → runs URL/domain/content analysis concurrently → calls the Python ML service for a prediction → blends both into a risk score and level → saves to history if logged in → returns the full JSON report, rendered as the result page." },
    ],
  },
  {
    title: "Machine Learning",
    items: [
      { q: "Why Random Forest over Logistic Regression, SVM, or a neural network?", a: "The features are counts, ratios, and booleans with non-linear relationships. Random Forest captures interactions without manual feature engineering, needs no feature scaling, resists overfitting via bagging, and gives interpretable feature importances. A neural network would need far more data for a marginal gain on tabular data this size." },
      { q: "What features did the model use?", a: "28 lexical/structural features from the URL string: length, domain/path length, dot/hyphen/digit/underscore counts, subdomain count, IP-as-host, @ symbol, disguised double-slash redirects, HTTPS, non-standard port, punycode, known shorteners, high-abuse TLDs, credential-lure keywords, and domain entropy (a randomness measure)." },
      { q: "What dataset did you use, and what are its limitations?", a: 'A public ~420,000-row dataset of URLs labeled "good"/"bad". Honestly: "bad" covers malicious URLs broadly, not phishing exclusively, and the "good" examples skew toward simpler, older-style URLs — exactly why the model needed calibration instead of being trusted blindly.' },
      { q: "How did you handle the imbalanced classes (84% legitimate / 16% phishing)?", a: 'Tried class_weight="balanced" first, but it made the model too aggressive, causing real-world false positives on major sites. Switched to the natural class prior instead, producing better-calibrated probabilities, verified against curated known-legitimate and known-phishing-pattern URLs.' },
      { q: "What do precision and recall mean here, and which matters more?", a: 'Precision = of the URLs flagged as phishing, how many actually are. Recall = of the actual phishing URLs, how many got caught. Low precision is especially damaging for a security tool\'s credibility — users stop trusting warnings once "the boy cries wolf."' },
      { q: "What is overfitting, and how did you check for it?", a: "Overfitting is when a model memorizes training data instead of learning generalizable patterns. Checked by comparing train-set accuracy against a held-out test set never used during training; a small gap (~1%) indicated healthy generalization." },
      { q: "Why is the trained model saved with joblib instead of retraining on every request?", a: "Training takes minutes over hundreds of thousands of rows — impractical per API call. joblib serializes the fitted model once after training; the FastAPI service loads it a single time at startup and reuses it in memory." },
      { q: "Why must feature extraction be identical between training and prediction?", a: "The model learns a mapping from a specific, ordered feature vector to a label. If prediction computed features differently than training did, predictions would be meaningless. The same feature_extractor.py module is imported by both training and prediction — one source of truth." },
    ],
  },
  {
    title: "Backend / API",
    items: [
      { q: "What is SSRF, and how is it prevented here?", a: "Server-Side Request Forgery — tricking a server into requesting internal/private network resources on the attacker's behalf. Prevented by resolving the hostname first, rejecting private/loopback/reserved IP ranges before fetching, then pinning the connection to that validated IP so DNS can't change between the check and the real request. Every redirect hop is re-validated." },
      { q: "How does JWT authentication work end-to-end?", a: "On login/register, the server verifies credentials and signs a JWT containing the user's id and email. The client attaches it as Authorization: Bearer <token> on later requests; the server verifies the signature to authenticate — no database lookup needed, which is what makes it stateless." },
      { q: "Why bcrypt for passwords instead of a fast hash like MD5/SHA-256?", a: "bcrypt is deliberately slow and salted, resisting brute-force and rainbow-table attacks — fast hashes can be brute-forced at billions of attempts per second on modern hardware." },
      { q: "How do you prevent one user from seeing another's scan history?", a: "The history query is always scoped to req.user.id from the verified JWT payload — never from anything the client supplies directly." },
      { q: "What's the difference between requireAuth and optionalAuth middleware here?", a: 'requireAuth rejects with 401 if there\'s no valid token — used for scan history. optionalAuth attaches the user if a token is present but never rejects otherwise — used on the scan endpoint, so anonymous scanning keeps working exactly as before.' },
      { q: "Why rate-limit the API?", a: "To blunt brute-force credential attacks on login/register and stop the scan endpoint from being used to hammer the server or a third-party site." },
    ],
  },
  {
    title: "Security",
    items: [
      { q: "Why does the system never execute JavaScript from a scanned website?", a: "Running an untrusted page's script would expose the scanning server itself to attack. The page is fetched as raw text and parsed with Cheerio, a static markup parser with no execution capability at all." },
      { q: "Why validate and normalize the submitted URL before anything else?", a: "To reject dangerous schemes outright (javascript:, file:, data:) before any analysis runs, and ensure every downstream component receives one consistent, well-formed URL shape." },
      { q: "List the security measures in this system.", a: "SSRF guard with DNS-rebinding protection, strict URL scheme validation, no script execution on scanned pages, request/response size and time limits, rate limiting, bcrypt password hashing, stateless JWT auth, CORS origin restriction, Helmet security headers, and a fail-closed database guard." },
    ],
  },
  {
    title: "Frontend",
    items: [
      { q: "Why React with TypeScript?", a: "Component reuse across pages, and TypeScript catches shape mismatches between the API response and what the UI expects at compile time rather than as a runtime crash." },
      { q: "How do protected routes work?", a: "A ProtectedRoute wrapper checks the auth context; while the session is being restored it shows nothing, if there's no authenticated user it redirects to /login (remembering the originally requested page), otherwise it renders the page." },
      { q: "Where is the JWT stored on the client, and what's the tradeoff?", a: "localStorage, so it survives a page refresh. The tradeoff is that anything able to run JavaScript on the page (an XSS vulnerability) could read it — an httpOnly cookie would be safer but harder for a plain SPA plus browser extension to share." },
    ],
  },
  {
    title: "Extension",
    items: [
      { q: "Why Manifest V3?", a: "It's Chrome's current extension platform — Manifest V2 is deprecated and being phased out." },
      { q: "What permissions does the extension request, and why?", a: "activeTab/tabs to read the current tab's URL only when the user clicks Analyze Website, and a host permission scoped to the backend's own origin, needed to send that URL for analysis. Nothing broader — least privilege." },
      { q: 'Why can\'t clicking "Add Extension" install it directly?', a: "Chrome has no API for a webpage to install a browser extension — a deliberate security boundary. The closest available flow for an unpublished extension is: download the packaged zip, then walk through Chrome's own Load unpacked developer-mode flow." },
    ],
  },
  {
    title: "Testing",
    items: [
      { q: "How did you verify the ML model's real-world accuracy, and what did you find?", a: 'Ran it against curated known-legitimate, synthetic known-phishing-pattern, and unseen URLs. The first configuration (class_weight="balanced") flagged 13 of 18 real well-known URLs — including Google and GitHub — as phishing. Fixed by retraining with the natural class prior, cutting real-world false positives roughly in half while keeping strong recall on phishing patterns.' },
      { q: "How did you test the full pipeline end-to-end?", a: "Automated a real browser to click through the actual UI — register, run a real scan, inspect the live network response for genuine ML output, confirm the scan appeared in that user's history and nowhere else, and confirm the Chrome extension's downloaded package actually loads in Chrome the same way Load unpacked does internally." },
    ],
  },
];

function QAItem({ q, a }: QA) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-xl border border-teal-300/15 bg-[#08151f] overflow-hidden">
      <button
        onClick={() => setOpen((v) => !v)}
        className="w-full flex items-center gap-3 px-5 py-4 text-left text-sm font-medium text-white"
      >
        <span
          className={`text-teal-300 text-[11px] shrink-0 transition-transform ${open ? "rotate-90" : ""}`}
        >
          ▸
        </span>
        {q}
      </button>
      {open && <div className="px-5 pb-4 pl-11 text-[13.5px] leading-relaxed text-slate-400">{a}</div>}
    </div>
  );
}

export default function LearnMorePage() {
  return (
    <div className="min-h-screen w-full bg-[#04121c] text-white font-sans">
      <header className="flex items-center justify-between px-6 py-5 sm:px-10 lg:px-16 border-b border-teal-300/10">
        <Link to="/" className="inline-flex items-center gap-2 text-sm text-slate-400 hover:text-slate-200 transition-colors">
          <ArrowLeft className="h-4 w-4" /> Back home
        </Link>
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="h-6 w-6 text-teal-300" />
          <span className="font-bold tracking-tight">PhisGuard</span>
        </div>
      </header>

      <main className="max-w-3xl mx-auto px-6 sm:px-10 py-16">
        <p className="text-[11px] tracking-[0.16em] uppercase text-teal-300 font-semibold mb-3">How it works</p>
        <h1 className="text-4xl sm:text-5xl font-extrabold tracking-tight leading-tight mb-6">
          Learn more about PhisGuard
        </h1>
        <p className="text-slate-400 text-base leading-relaxed max-w-2xl mb-16">
          PhisGuard checks whether a URL is likely to be a phishing site by combining fast
          lexical/domain/content heuristics with a Random Forest model trained from scratch —
          then blends both into one risk score, so the system keeps working even if a
          dependency is temporarily unavailable. Here's the full picture: what was built, the
          technology behind it, and why each decision was made.
        </p>

        <section className="mb-16">
          <h2 className="text-2xl font-bold mb-4 pb-3 border-b border-teal-300/10">Overview</h2>
          <p className="text-slate-400 text-[15px] leading-relaxed max-w-2xl">
            Four parts work together: a <strong className="text-white">Python ML service</strong> running
            a Random Forest classifier trained on ~411,000 labeled URLs; a{" "}
            <strong className="text-white">Node.js backend</strong> that validates input, runs its own
            lexical/domain/content analysis, calls the ML service, blends both into a risk
            score, and persists results; a <strong className="text-white">React frontend</strong> with
            authentication and scan history; and a{" "}
            <strong className="text-white">Chrome extension</strong> for scanning the page you're
            currently on without leaving the browser. No single signal is trusted alone.
          </p>
        </section>

        <section className="mb-16">
          <h2 className="text-2xl font-bold mb-4 pb-3 border-b border-teal-300/10">Request Flow</h2>
          <p className="text-[13px] text-slate-500 mb-5">What happens, step by step, for one scan.</p>
          <ol className="space-y-3">
            {FLOW.map((step, i) => (
              <li key={i} className="flex gap-3 text-[14px] text-slate-400 leading-relaxed">
                <span className="shrink-0 flex h-6 w-6 items-center justify-center rounded-full bg-teal-400/10 text-[11px] font-bold text-teal-300">
                  {i + 1}
                </span>
                {step}
              </li>
            ))}
          </ol>
        </section>

        <section className="mb-16">
          <h2 className="text-2xl font-bold mb-4 pb-3 border-b border-teal-300/10">Tech Stack &amp; Why</h2>
          <div className="overflow-x-auto rounded-xl border border-teal-300/10">
            <table className="w-full text-[13px]">
              <thead>
                <tr className="border-b border-teal-300/10 text-left text-slate-500 uppercase text-[10.5px] tracking-wide">
                  <th className="px-4 py-3 font-semibold">Layer</th>
                  <th className="px-4 py-3 font-semibold">Technology</th>
                  <th className="px-4 py-3 font-semibold">Why</th>
                </tr>
              </thead>
              <tbody>
                {STACK.map((row) => (
                  <tr key={row.layer} className="border-b border-teal-300/5 last:border-0 align-top">
                    <td className="px-4 py-3 font-semibold text-white whitespace-nowrap">{row.layer}</td>
                    <td className="px-4 py-3 text-teal-300 whitespace-nowrap">{row.tech}</td>
                    <td className="px-4 py-3 text-slate-400">{row.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="mb-16">
          <h2 className="text-2xl font-bold mb-4 pb-3 border-b border-teal-300/10">Key Design Decisions</h2>
          <div className="space-y-5">
            {DECISIONS.map((d) => (
              <div key={d.q} className="border-l-2 border-teal-400/50 pl-4">
                <p className="text-white font-semibold text-[14.5px] mb-1">{d.q}</p>
                <p className="text-slate-400 text-[13.5px] leading-relaxed">{d.a}</p>
              </div>
            ))}
          </div>
        </section>

        <section>
          <h2 className="text-2xl font-bold mb-1 pb-3 border-b border-teal-300/10">Viva Q&amp;A</h2>
          <p className="text-[13px] text-slate-500 mb-6 mt-3">Tap a question to reveal the answer.</p>

          <div className="space-y-8">
            {QA_GROUPS.map((group) => (
              <div key={group.title}>
                <p className="text-[12px] font-bold uppercase tracking-wide text-teal-300 mb-3">
                  {group.title}
                </p>
                <div className="space-y-2.5">
                  {group.items.map((item) => (
                    <QAItem key={item.q} q={item.q} a={item.a} />
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>

        <div className="mt-20 text-center">
          <Link
            to="/scanner"
            className="inline-flex items-center gap-2 rounded-full bg-gradient-to-r from-teal-400 via-cyan-400 to-sky-500 px-8 py-3.5 text-sm font-bold text-[#04121c] shadow-[0_10px_40px_-8px_rgba(45,212,191,0.6)] transition-transform hover:scale-[1.04] active:scale-[0.98]"
          >
            Try scanning a URL
          </Link>
        </div>
      </main>
    </div>
  );
}
