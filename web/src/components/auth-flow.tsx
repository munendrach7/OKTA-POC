"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import type { AuthState } from "@okta/okta-auth-js";
import type { BrowserAuth } from "@/lib/hybrid-auth-client";
import { getOkta, getOktaFunction } from "@/lib/okta-client";
import { fetchProtectedProfile, fetchOktaFunctionProfile, profileErrorMessage, SignInRequired } from "@/lib/browser-api";
import { parseProfileResponse, parseOktaFunctionProfile, type ProfileResponse, type OktaFunctionProfile } from "@/lib/profile-response";

const entraSteps = [
  {
    title: "A signed-in browser", label: "Browser", boundary: "USER IDENTITY",
    description: "Next.js completes Authorization Code + PKCE and validates the login nonce. The browser keeps access and ID tokens only in memory. Next.js reads an encrypted HttpOnly refresh cookie to renew them, with Origin and CSRF validation.",
    code: "Browser memory: access + ID tokens\nNext.js: PKCE exchange + refresh\nCookie: encrypted refresh token\nHttpOnly; Secure; SameSite=Lax\n\nNo refresh token in JavaScript.",
    note: "The server validates state, nonce and ID-token signatures. XSS can still act as the current user; CSP reduces script-injection risk.",
  },
  {
    title: "One container, UI and API", label: "Next.js UI", boundary: "AZURE CONTAINER APPS",
    description: "Azure Container Apps hosts one Next.js application. It serves the React UI to your browser and runs the server-side API routes. The UI calls its own origin's /api/profile endpoint.",
    code: "Browser -> Next.js /api/profile\n\nAuthorization: Bearer <Okta access token>\nX-Okta-Id-Token: <ID token for user context>\n\nNo client-supplied user headers.",
    note: "The UI executes in your browser; the BFF executes on the server.",
  },
  {
    title: "Validate the API credential", label: "Next.js API", boundary: "TRUST BOUNDARY 01",
    description: "Next.js Proxy authenticates the access token. The route checks RS256 signature, issuer, API audience, issued-at/expiry, SPA client and api.read scope, and requires a signed uid. It does not decode or validate the ID token; it forwards that header unchanged with the access-token-verified uid. The Function owns ID-token validation.",
    code: "Access token -> authenticate + api.read + uid\nID-token header -> forward unchanged\nNo ID-token decoding or email extraction\nID token + verified access uid -> Function",
    note: "Invalid access tokens stop here. Missing or invalid ID context reaches the Function for its authentication decision.",
  },
  {
    title: "A small budget protects the backend", label: "Rate limit", boundary: "AFTER AUTHENTICATION",
    description: "The API handler checks a fixed-window quota keyed by the verified issuer and subject. Each user gets five protected API requests per minute on this server process, shared by /api/flow and /api/profile. Over-limit calls stop before workload-token acquisition.",
    code: "Verified identity -> per-process quota\n5 requests / 60 seconds\n\nRequest 6 -> HTTP 429\nRetry-After: <seconds>\nX-RateLimit-Remaining: 0",
    note: "Demo limiter: each replica has its own quota; restart or scale-to-zero resets it. This is not a distributed limit or edge-level abuse protection.",
  },
  {
    title: "A different token, a different identity", label: "Managed identity", boundary: "WORKLOAD IDENTITY",
    description: "The BFF uses its user-assigned managed identity to obtain an Entra access token for the Function API. Azure Identity's token provider reuses a valid cached token and acquires or refreshes one when necessary.",
    code: "ManagedIdentityCredential\n  -> getBearerTokenProvider()\n  -> api://<Function API>/.default\n\nOkta access token is not exchanged or forwarded.",
    note: "Microsoft Entra issues the workload token. It identifies the BFF, not the signed-in user.",
  },
  {
    title: "The Function checks its caller", label: "Function", boundary: "TRUST BOUNDARY 02",
    description: "Easy Auth authenticates the Entra workload token, then Function code checks the expected application principal and Function.Invoke role. The Function independently validates the ID token and binds its subject to the access-token-verified uid. Next.js also validates ID tokens when completing login and renewal.",
    code: "GET Function /api/profile\nAuthorization: Bearer <Entra workload token>\nX-Okta-Id-Token: <ID token context>\nX-Okta-User-Id: <BFF-verified access uid>\n\nWorkload authorization -> independent ID validation",
    note: "The ID token is additional user context, never the API credential. Next.js matches the login nonce to its protected transaction cookie.",
  },
  {
    title: "The response returns to you", label: "Response", boundary: "REQUEST COMPLETE",
    description: "After authentication and authorization succeed, the Function returns its response. Next.js checks the response before passing it to the browser. Checking the response does not decode or validate the forwarded ID token.",
    code: "Function -> Next.js server -> browser\n\nResponse",
    note: "Walkthrough timing is illustrative. Use the separate live-call button to exercise the actual API.",
  },
] as const;

const oktaSteps = [
  {
    title: "A separate browser session", label: "Browser", boundary: "USER IDENTITY",
    description: "A dedicated SPA client signs in through its own Okta authorization server using Authorization Code + PKCE. The SDK requests openid, profile, email and pocbackendapi, with isolated token and transaction storage.",
    code: "Okta Auth JS -> Authorization Code + PKCE\nScopes: openid profile email pocbackendapi\nSeparate tokenManager and transaction keys\n\nNo client secret. No refresh token requested.",
    note: "This walkthrough starts after sign-in. A browser session is not proof that the Function accepts its access token.",
  },
  {
    title: "The browser calls its own origin", label: "Next.js UI", boundary: "AZURE CONTAINER APPS",
    description: "One Next.js container hosts both the UI and the server-side relay. The browser asks the SDK for a current access token and calls /api/okta-function/profile on its own origin.",
    code: "Browser -> Next.js /api/okta-function/profile\nAuthorization: Bearer <Okta access token>\n\nNo ID token or user-context headers.",
    note: "The ID token stays in the browser and is never used as the Function API credential.",
  },
  {
    title: "A relay, not a token verifier", label: "BFF relays", boundary: "FIXED DESTINATION",
    description: "This exact Proxy path bypasses BFF JWT validation. The handler forwards the Authorization header unchanged to the configured Function /api/okta-profile. Missing and invalid credentials also reach the Function.",
    code: "Fixed HTTPS target: Function /api/okta-profile\nAuthorization header -> unchanged\nredirect: error\n\nNo cookies, principal headers or Entra token.",
    note: "Next.js does not decode or authenticate this token. The caller cannot choose the relay destination.",
  },
  {
    title: "Quota follows the Function response", label: "Response quota", boundary: "AFTER UPSTREAM SUCCESS",
    description: "Only after a successful, shape-checked Function response does Next.js have a trustworthy issuer and subject for its five-per-minute, per-process quota. Even the sixth request reaches the Function before the relay returns 429.",
    code: "Function success -> validated response shape\nVerified caller issuer + subject -> quota\n5 successful responses / 60 seconds\n\nOver budget -> HTTP 429 + Retry-After",
    note: "This limits successful BFF responses, not Function load. Authentication failures do not consume the authenticated-user quota.",
  },
  {
    title: "The same user token reaches Easy Auth", label: "Okta identity", boundary: "USER TOKEN, NOT WORKLOAD TOKEN",
    description: "Okta issues the access token for the separate API audience. The relay forwards that same bearer credential; there is no managed-identity acquisition, Entra token exchange or BFF-issued credential in this flow.",
    code: "Issuer: separate Okta authorization server\nAudience: configured Okta Function audience\nSPA cid + pocbackendapi scope\n\nBrowser bearer -> relay -> Function Easy Auth",
    note: "Only illustrative placeholders are shown. Real access tokens and raw Easy Auth headers are never displayed.",
  },
  {
    title: "The Function owns authentication", label: "Function", boundary: "FUNCTION TRUST BOUNDARY",
    description: "Function App Easy Auth validates signature, issuer, audience and lifetime using its Okta OIDC provider. Function code then authorizes the platform-injected provider, issuer, audience, SPA client, subject and pocbackendapi scope.",
    code: "Easy Auth -> authenticate Okta bearer\nFunction -> authorize trusted principal claims\nMissing/invalid token -> 401\nDisallowed caller/scope -> 403",
    note: "No BFF authentication fallback, ID-token substitution or Entra provider is used.",
  },
  {
    title: "Only verified caller claims return", label: "Response", boundary: "REQUEST COMPLETE",
    description: "The relay allowlists and shape-checks a successful Function response, applies its response quota, then returns the service message and Okta caller claims. Function 401/403 errors remain explicit authentication or authorization failures.",
    code: "Function -> Next.js relay -> browser\n\n{\n  message: <service result>,\n  caller: { identityType: \"okta\", subject,\n    issuer, audience, clientId, scopes }\n}",
    note: "Use the live-call button to test actual Function acceptance. Animation is illustrative, not a trace or an authorized API call.",
  },
] as const;

function NodeIcon({ kind }: { kind: "browser" | "ui" | "server" | "identity" | "function" }) {
  return <svg viewBox="0 0 32 32" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
    {kind === "browser" || kind === "ui" ? <>
      <rect x="4" y="5" width="24" height="19" rx="3" /><path d="M4 11h24M12 28h8M16 24v4" />
      <circle cx="8" cy="8" r=".5" /><circle cx="11" cy="8" r=".5" />
    </> : kind === "server" ? <>
      <rect x="5" y="5" width="22" height="9" rx="2" /><rect x="5" y="18" width="22" height="9" rx="2" />
      <path d="M9 9h1M9 22h1M17 9h6M17 22h6" />
    </> : kind === "identity" ? <>
      <path d="M16 3l11 5v8c0 7-11 13-11 13S5 23 5 16V8l11-5Z" /><path d="m11 16 3 3 7-7" />
    </> : <><path d="m18 3-10 15h8l-2 11 10-16h-8l2-10Z" /></>}
  </svg>;
}

export default function AuthFlow({ kind }: { kind: "entra" | "okta" }) {
  const isOkta = kind === "okta";
  const steps = isOkta ? oktaSteps : entraSteps;
  const [auth, setAuth] = useState<BrowserAuth>();
  const [session, setSession] = useState<AuthState | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [gateError, setGateError] = useState("");
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [tab, setTab] = useState<"explanation" | "request">("explanation");
  const [liveResult, setLiveResult] = useState<ProfileResponse | OktaFunctionProfile>();
  const [liveError, setLiveError] = useState("");
  const [busy, setBusy] = useState(false);
  const lastSubject = useRef<string | undefined>(undefined);

  useEffect(() => {
    let disposed = false;
    let current: BrowserAuth | undefined;
    const update = (value: AuthState) => {
      if (disposed) return;
      const subject = value.idToken?.claims.sub;
      if (!value.isAuthenticated || subject !== lastSubject.current) {
        setAuthorized(false); setLiveResult(undefined); setLiveError("");
      }
      lastSubject.current = subject;
      setSession(value);
    };
    void (isOkta ? getOktaFunction() : getOkta()).then(async (okta) => {
      if (disposed) return;
      current = okta;
      setAuth(okta);
      okta.authStateManager.subscribe(update);
      await okta.start();
      const restored = okta.authStateManager.getAuthState();
      if (!disposed && restored) update(restored);
    }).catch(() => {
      console.warn("Flow session initialization failed");
      if (!disposed) setGateError("Sign-in could not be initialized. Return home and try again.");
    });
    return () => { disposed = true; current?.authStateManager.unsubscribe(update); };
  }, [isOkta]);

  const signedIn = session?.isAuthenticated === true;
  const sessionSubject = session?.idToken?.claims.sub;
  useEffect(() => {
    if (!auth || !signedIn) return;
    if (isOkta) return;
    let disposed = false;
    const controller = new AbortController();
    void auth.getOrRenewAccessToken().then(async (token) => {
      if (!token) throw new SignInRequired();
      const response = await fetch("/api/flow", {
        headers: { Authorization: `Bearer ${token}` }, cache: "no-store", signal: controller.signal,
      });
      if (!response.ok) throw new Error(await profileErrorMessage(response));
      const body: unknown = await response.json();
      if (typeof body !== "object" || body === null || !("authenticated" in body) || body.authenticated !== true) {
        throw new Error("Invalid flow authorization response");
      }
      if (!disposed) { setAuthorized(true); setGateError(""); }
    }).catch((error: unknown) => {
      if (!disposed) {
        console.warn("Flow access verification failed");
        setAuthorized(false);
        setGateError(error instanceof Error ? error.message : "Your session could not be verified. Return home and sign in again.");
      }
    });
    return () => { disposed = true; controller.abort(); };
  }, [auth, signedIn, sessionSubject, isOkta]);

  const canExplore = signedIn && (isOkta || authorized);

  useEffect(() => {
    if (!playing || !canExplore) return;
    const timer = window.setTimeout(() => {
      setStep(Math.min(step + 1, steps.length - 1));
      if (step >= steps.length - 2) setPlaying(false);
    }, 2200);
    return () => window.clearTimeout(timer);
  }, [playing, step, canExplore, steps.length]);

  async function callLive() {
    if (!auth || !canExplore || busy) return;
    setBusy(true); setLiveError(""); setLiveResult(undefined);
    try {
      const response = await (isOkta ? fetchOktaFunctionProfile(auth) : fetchProtectedProfile(auth));
      if (!response.ok) { setLiveError(await profileErrorMessage(response)); return; }
      const body: unknown = await response.json();
      const result = isOkta ? parseOktaFunctionProfile(body) : parseProfileResponse(body);
      if (auth.authStateManager.getAuthState()?.isAuthenticated && lastSubject.current === sessionSubject) setLiveResult(result);
    } catch (error) {
      console.warn("Flow live request failed");
      setLiveError(error instanceof SignInRequired ? error.message : "The live request could not be completed.");
    } finally { setBusy(false); }
  }

  if (!canExplore || gateError) {
    return <main className="callback-page">
      <section className="panel callback-panel">
        <span className="eyebrow">Authenticated experience</span>
        <h1>{gateError ? "Unable to verify access" : session === null || signedIn ? "Verifying your session" : "Sign in to explore"}</h1>
        <p className="muted" role={gateError ? "alert" : "status"}>
          {gateError || (session === null || signedIn ? isOkta ? "Restoring the separate Okta browser session. Function acceptance is tested only by a live API call." : "Checking your Okta session and server-side API access." : "The interactive implementation flow is available after sign-in.")}
        </p>
        <Link className="button-link" href="/">Return home &rarr;</Link>
      </section>
    </main>;
  }

  const current = steps[step];
  function selectStep(index: number) { setStep(index); setPlaying(false); }
  function play() { if (step === steps.length - 1) setStep(0); setPlaying(!playing); }
  function nodeClass(active: boolean) { return `flow-node${active ? " is-active" : ""}`; }

  return <main className="app-shell flow-shell">
    <header className="topbar">
      <Link href="/" className="flow-brand"><span className="brand-mark" aria-hidden="true" />Identity Lab <span className="brand-divider">/</span> <span className="brand-product">Architecture</span></Link>
      <span className="status-pill connected"><span className="status-dot" />{isOkta ? "Browser session restored" : "Access verified"}</span>
    </header>
    <section className="flow-hero">
      <Link href="/" className="flow-back">&larr; Back to dashboard</Link>
      <span className="eyebrow">{isOkta ? "Okta-backed API authentication" : "Entra-backed API authentication"}</span>
      <h1>Follow the trust.<br /><span>Not just the arrows.</span></h1>
      <p>{isOkta ? "Your browser. One fixed-destination relay. Okta Easy Auth at the Function. Follow the same user token across each boundary." : "Your browser. One Next.js container. Two identities. Explore exactly where authentication happens and what crosses each boundary."}</p>
      <div className="flow-legend"><span><i className="user-dot" />Okta user token</span>{!isOkta && <span><i className="workload-dot" />Entra workload token</span>}<span className="small-tag">Illustrative walkthrough</span></div>
    </section>

    <section className={`panel flow-map${playing ? " is-playing" : ""}`} aria-label="Interactive authentication architecture">
      <div className="panel-heading"><span className="eyebrow">System topology</span><span className="small-tag">{String(step + 1).padStart(2, "0")} / {String(steps.length).padStart(2, "0")}</span></div>
      <div className="flow-topology">
        <div className="flow-outside">
          <button className={nodeClass(step === 0 || step === 6)} onClick={() => selectStep(step === 6 ? 6 : 0)} aria-label="Inspect browser step">
            <span className="flow-icon"><NodeIcon kind="browser" /></span><strong>Your browser</strong><span>React UI + Okta SDK</span><small>USER SESSION</small>
          </button>
        </div>
        <div className="flow-container">
          <div className="flow-container-heading"><span className="eyebrow">Azure Container Apps</span><span className="small-tag">One Next.js application</span></div>
          <div className="flow-container-nodes">
            <button className={nodeClass(step === 1)} onClick={() => selectStep(1)}>
              <span className="flow-icon"><NodeIcon kind="ui" /></span><strong>UI hosting</strong><span>Pages &amp; React assets</span><small>SERVED TO THE BROWSER</small>
            </button>
            <span className={`flow-connector user-wire${step === 1 || step === 2 ? " active" : ""}`} aria-hidden="true"><i /></span>
            <button className={nodeClass(step === 2)} onClick={() => selectStep(2)}>
              <span className="flow-icon"><NodeIcon kind="server" /></span><strong>Next.js BFF</strong><span>{isOkta ? "Fixed-destination relay" : "Proxy + API routes"}</span><small>{isOkta ? "FORWARD, DO NOT VALIDATE" : "VERIFY & AUTHORIZE"}</small>
            </button>
          </div>
          <div className="flow-boundary-label">{isOkta ? "01 / Token relayed unchanged; validated at the Function" : "01 / Okta token is validated here"}</div>
          <button className={`flow-budget${step === 3 ? " is-active" : ""}`} onClick={() => selectStep(3)}><span>{isOkta ? "Post-Function response quota" : "Authenticated API rate limit"}</span><strong>5 / min</strong><small>{isOkta ? "Applied after upstream success, per user/process" : "Per user, per server process"}</small></button>
        </div>
        <div className="flow-outside">
          <button className={nodeClass(step === 5)} onClick={() => selectStep(5)}>
            <span className="flow-icon"><NodeIcon kind="function" /></span><strong>Azure Function</strong><span>{isOkta ? "Okta Easy Auth + scope check" : "Easy Auth + role check"}</span><small>{isOkta ? "POCBACKENDAPI" : "FUNCTION.INVOKE"}</small>
          </button>
        </div>
        <span className={`flow-edge flow-edge-user${step === 1 ? " active" : ""}`} aria-hidden="true"><i /></span>
        <span className={`flow-edge ${isOkta ? "flow-edge-relay" : "flow-edge-workload"}${step === 5 ? " active" : ""}`} aria-hidden="true"><i /></span>
      </div>
      <div className="flow-identity-row">
        <span className={`flow-identity-wire${step === 4 ? " active" : ""}`} aria-hidden="true"><i /></span>
        <button className={`flow-identity-node${step === 4 ? " is-active" : ""}`} onClick={() => selectStep(4)}>
          <span className="flow-icon"><NodeIcon kind="identity" /></span>
          <span><strong>{isOkta ? "Okta authorization server" : "Managed identity + Microsoft Entra"}</strong><small>{isOkta ? "Same user access token. No exchange or managed identity." : "Acquire when needed. Reuse while valid. No client secret."}</small></span>
          <span className="small-tag">{isOkta ? "USER" : "WORKLOAD"}</span>
        </button>
      </div>
      <div className={`flow-return${step === 6 ? " active" : ""}`}><span aria-hidden="true">&larr;</span> Function result &rarr; {isOkta ? "Response shape check + quota" : "BFF validation"} &rarr; UI <span className="small-tag">{isOkta ? "Okta caller claims" : "Verified ID claims"}</span></div>
    </section>

    <div className="flow-controls">
      <button onClick={play} aria-label={playing ? "Pause walkthrough" : "Play walkthrough"}>{playing ? "Pause" : step === steps.length - 1 ? "Replay flow" : "Play flow"}<span aria-hidden="true">{playing ? "II" : "\u25B6"}</span></button>
      <button className="secondary" disabled={step === 0} onClick={() => selectStep(step - 1)}>Previous</button>
      <button className="secondary" disabled={step === steps.length - 1} onClick={() => selectStep(step + 1)}>Next</button>
      <span className="flow-controls-note">Click a node or step to inspect it.</span>
    </div>
    <nav className="flow-stepper" aria-label="Walkthrough steps">
      {steps.map((item, index) => <button key={item.label} className={index === step ? "current" : index < step ? "complete" : ""} aria-current={index === step ? "step" : undefined} onClick={() => selectStep(index)}>
        <span>{String(index + 1).padStart(2, "0")}</span>{item.label}
      </button>)}
    </nav>
    <section className="panel flow-inspector">
      <div className="flow-inspector-heading"><span className="eyebrow">{current.boundary}</span><div className="flow-tabs" role="tablist" aria-label="Step details" onKeyDown={(event) => {
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
        event.preventDefault();
        const nextTab = event.key === "Home" ? "explanation" : event.key === "End" ? "request" : tab === "explanation" ? "request" : "explanation";
        setTab(nextTab);
        event.currentTarget.querySelector<HTMLButtonElement>(`#${nextTab}-tab`)?.focus();
      }}>
        <button id="explanation-tab" role="tab" tabIndex={tab === "explanation" ? 0 : -1} aria-selected={tab === "explanation"} aria-controls="flow-detail" onClick={() => setTab("explanation")}>Explanation</button>
        <button id="request-tab" role="tab" tabIndex={tab === "request" ? 0 : -1} aria-selected={tab === "request"} aria-controls="flow-detail" onClick={() => setTab("request")}>Implementation</button>
      </div></div>
      <div id="flow-detail" role="tabpanel" aria-labelledby={`${tab}-tab`} className="flow-detail" aria-live={playing ? "off" : "polite"}>
        <span className="flow-detail-number" aria-hidden="true">{String(step + 1).padStart(2, "0")}</span>
        <div key={`${step}-${tab}`} className="flow-detail-content">
          <h2>{current.title}</h2>
          {tab === "explanation" ? <p>{current.description}</p> : <pre>{current.code}</pre>}
          <p className="flow-detail-note">{current.note}</p>
        </div>
      </div>
    </section>
    <section className="panel flow-live">
      <div className="flow-live-heading"><div><span className="eyebrow">Beyond the illustration</span><h2>Run the real protected request</h2><p className="muted">A separate live call, using your current access token. The diagram is not a server trace.</p></div>
        <button disabled={busy} onClick={() => void callLive()}>{busy ? "Calling the Function..." : "Make a live API call"}<span aria-hidden="true">&rarr;</span></button>
      </div>
      {liveError && <p className="notice error" role="alert">{liveError}</p>}
      {liveResult && <><p className="notice success" role="status">{liveResult.message}</p><div className="code-heading"><span>Live Function response</span><span>No tokens</span></div><pre>{JSON.stringify(liveResult, null, 2)}</pre></>}
    </section>
    <footer className="footer"><span>Same application. Separate trust boundaries.</span><span>{isOkta ? "Only the Function authenticates the relayed access token." : "Entra authenticates the API; the Function verifies ID context."}</span></footer>
  </main>;
}
