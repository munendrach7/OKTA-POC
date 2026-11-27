"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import type { AuthState } from "@okta/okta-auth-js";
import type { BrowserAuth } from "@/lib/hybrid-auth-client";
import { getOkta } from "@/lib/okta-client";
import OktaFunctionPanel from "@/components/okta-function-panel";
import { fetchProtectedProfile, profileErrorMessage, SignInRequired } from "@/lib/browser-api";
import { parseProfileResponse, type CallerClaims, type UserContext, type IdTokenClaims } from "@/lib/profile-response";

export default function Home() {
  const [auth, setAuth] = useState<BrowserAuth>();
  const [state, setState] = useState<AuthState | null>(null);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const [caller, setCaller] = useState<CallerClaims>();
  const [user, setUser] = useState<UserContext>();
  const [idTokenClaims, setIdTokenClaims] = useState<IdTokenClaims>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let disposed = false;
    let current: BrowserAuth | undefined;
    const update = (value: AuthState) => {
      if (!disposed) {
        setState(value);
        if (!value.isAuthenticated) { setCaller(undefined); setResult(""); setUser(undefined); setIdTokenClaims(undefined); }
      }
    };
    const renewalFailed = () => {
      console.warn("Okta session renewal failed");
      if (!disposed) setError("Your session could not be renewed. Please sign in again.");
    };
    void getOkta().then(async (okta) => {
      if (disposed) return;
      current = okta;
      okta.authStateManager.subscribe(update);
      okta.tokenManager.on("error", renewalFailed);
      setAuth(okta);
      await okta.start();
      if (!disposed) setState(okta.authStateManager.getAuthState());
    }).catch(() => {
      console.warn("Okta initialization failed");
      if (!disposed) setError("Sign-in could not be initialized. Please reload and try again.");
    });
    return () => {
      disposed = true;
      current?.authStateManager.unsubscribe(update);
      current?.tokenManager.off("error", renewalFailed);
    };
  }, []);

  async function perform(action: () => Promise<void>, message: string) {
    setBusy(true); setError(""); setResult(""); setCaller(undefined); setUser(undefined); setIdTokenClaims(undefined);
    try { await action(); } catch (failure) {
      console.warn("Application action failed");
      setError(failure instanceof SignInRequired ? failure.message : message);
    } finally { setBusy(false); }
  }
  async function callProfile() {
    if (!auth) throw new SignInRequired();
    const response = await fetchProtectedProfile(auth);
    if (!response.ok) {
      setError(await profileErrorMessage(response));
      return;
    }
    const data = parseProfileResponse(await response.json());
    setResult(data.message); setCaller(data.caller); setUser(data.user); setIdTokenClaims(data.idTokenClaims);
  }
  const claims = state?.idToken?.claims;
  const signedIn = state?.isAuthenticated === true;
  const ready = !!auth && state !== null;
  return (
    <main className="app-shell">
      <header className="topbar">
        <div className="brand"><span className="brand-mark" aria-hidden="true" />Identity Lab<span className="brand-divider">/</span><span className="brand-product">Next.js</span></div>
        <span className={`status-pill ${signedIn ? "connected" : ""}`}>
          <span className="status-dot" aria-hidden="true" />
          {state === null ? "Initializing" : signedIn ? "Signed in" : "Signed out"}
        </span>
      </header>

      <div className="hero">
        <span className="eyebrow">Identity, end to end</span>
        <h1>One app.<br /><span>Two protected APIs.</span></h1>
        <p>Choose either API path below. Each sign-in has its own frontend client, authorization server and token storage.</p>
        <div className="technology-tags"><span>Next.js</span><span>Okta Auth JS</span><span>Azure Easy Auth</span></div>
      </div>

      <div className="dashboard-grid">
        <section className="panel session-panel" aria-labelledby="session-heading">
          <div className="panel-heading"><span className="eyebrow">01 / Entra Function</span><span className="small-tag">PKCE</span></div>
          <h2 id="session-heading">Entra-backed API</h2>
          <h3>{state === null ? "Restoring your session" : signedIn ? "You are signed in" : "Start with a secure sign-in"}</h3>
          <p className="muted">{signedIn ? "Access and ID tokens stay in memory. Next.js renews your session using an HttpOnly refresh cookie." : "Sign in through Okta to test the complete browser-to-Function flow. No client secret is required."}</p>
          {signedIn ? <>
            <dl className="identity-details">
              <dt>Name</dt><dd>{claims?.name ?? "Not supplied"}</dd>
              <dt>Email</dt><dd>{claims?.email ?? "Not supplied"}</dd>
              <dt>Subject</dt><dd className="monospace">{claims?.sub}</dd>
            </dl>
            <div className="actions">
              <button disabled={busy} onClick={() => void perform(callProfile, "Unable to call the protected service.")}>
                {busy ? "Please wait..." : "Call Entra-protected Function"}<span aria-hidden="true">&rarr;</span>
              </button>
              <button className="secondary" disabled={busy} onClick={() => void perform(async () => {
                if (!auth) throw new SignInRequired();
                await auth.signOut();
              }, "Sign-out failed. Please retry.")}>Sign out</button>
              <Link className="button-link secondary" href="/flow">Explore the auth flow <span aria-hidden="true">&rarr;</span></Link>
            </div>
          </> : <button disabled={!ready || busy} onClick={() => void perform(async () => {
            if (!auth) throw new SignInRequired();
            await auth.signInWithRedirect({ originalUri: "/" });
          }, "Sign-in failed. Please retry.")}>{ready ? "Sign in for Entra Function" : "Loading sign-in..."}<span aria-hidden="true">&rarr;</span></button>}
          {!signedIn && <div className="actions"><button className="secondary" disabled>Call Entra-protected Function</button></div>}
          <p className="muted">Okta signs you in. The BFF uses its managed identity to call the Entra Easy Auth-protected Function.</p>
          {busy && <p role="status" className="muted">Working on your request...</p>}
          {error && <p role="alert" className="notice error">{error}</p>}
          <div className="response-panel" aria-labelledby="response-heading">
            <h3 id="response-heading">Entra Function response</h3>
            {caller ? <>
              <p role="status" className="notice success">{result}</p>
              <div className="code-heading"><span>Verified managed-identity claims</span><span>JSON</span></div>
              <pre>{JSON.stringify(caller, null, 2)}</pre>
              <div className="code-heading"><span>User context verified by the Function</span><span>JSON</span></div>
              <pre>{JSON.stringify(user, null, 2)}</pre>
              <div className="code-heading"><span>Function-verified ID token claims</span><span>JSON</span></div>
              <pre>{JSON.stringify(idTokenClaims, null, 2)}</pre>
            </> : <p className="muted">Not verified yet. Sign in, then call the Function. Only a successful Function response appears here.</p>}
            <p className="muted">The Function independently validates the ID token as user context. Its API credential remains the BFF&apos;s Entra workload token. Raw tokens and nonce values are never displayed.</p>
          </div>
        </section>

        <OktaFunctionPanel />
      </div>

        <section className="panel flow-panel" aria-labelledby="flow-heading">
          <div className="panel-heading"><span className="eyebrow">02 / Trust boundaries</span><span className="small-tag">BFF</span></div>
          <h2 id="flow-heading">The Entra-backed request path</h2>
          <ol className="request-flow">
            <li><span className="step-number">1</span><div><h3>Okta identity</h3><p>Authorization Code + PKCE</p></div><span className="flow-label">USER</span></li>
            <li><span className="step-number">2</span><div><h3>Next.js BFF</h3><p>Access-token signature and scope checks</p></div><span className="flow-label">VERIFY</span></li>
            <li><span className="step-number">3</span><div><h3>Azure Function</h3><p>Entra Easy Auth + managed identity</p></div><span className="flow-label">WORKLOAD</span></li>
          </ol>
          <p className="flow-note">The Okta access token stays at the BFF. The ID token travels only as additional user context; Entra authenticates the Function call.</p>
        </section>

      <footer className="footer"><span>Built with Next.js. Secured by Okta and Microsoft Entra.</span><span>No client secrets in the browser.</span></footer>
    </main>
  );
}
