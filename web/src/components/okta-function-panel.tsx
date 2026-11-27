"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import type { AuthState, OktaAuth } from "@okta/okta-auth-js";
import { getOktaFunction, signInForOktaFunction } from "@/lib/okta-client";
import { fetchOktaFunctionProfile, profileErrorMessage, SignInRequired } from "@/lib/browser-api";
import { parseOktaFunctionProfile, type OktaFunctionProfile } from "@/lib/profile-response";

export default function OktaFunctionPanel() {
  const [auth, setAuth] = useState<OktaAuth>();
  const [state, setState] = useState<AuthState | null>(null);
  const [error, setError] = useState("");
  const [profile, setProfile] = useState<OktaFunctionProfile>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let disposed = false;
    let current: OktaAuth | undefined;
    const update = (value: AuthState) => {
      if (!disposed) {
        setState(value);
        if (!value.isAuthenticated) setProfile(undefined);
      }
    };
    const renewalFailed = () => {
      console.warn("Okta Function session renewal failed");
      if (!disposed) setError("This separate session could not be renewed. Please sign in again.");
    };
    void getOktaFunction().then(async (okta) => {
      if (disposed) return;
      current = okta;
      okta.authStateManager.subscribe(update);
      okta.tokenManager.on("error", renewalFailed);
      setAuth(okta);
      await okta.start();
      if (!disposed) setState(okta.authStateManager.getAuthState());
    }).catch(() => {
      console.warn("Okta Function initialization failed");
      if (!disposed) setError("The separate Okta Function sign-in is unavailable. Check its server configuration.");
    });
    return () => {
      disposed = true;
      current?.authStateManager.unsubscribe(update);
      current?.tokenManager.off("error", renewalFailed);
    };
  }, []);

  async function perform(action: () => Promise<void>, message: string) {
    setBusy(true); setError(""); setProfile(undefined);
    try { await action(); } catch (failure) {
      console.warn("Okta Function action failed");
      setError(failure instanceof SignInRequired ? failure.message : message);
    } finally { setBusy(false); }
  }

  async function callProfile() {
    if (!auth) throw new SignInRequired();
    const response = await fetchOktaFunctionProfile(auth);
    if (!response.ok) {
      if (response.status === 401) setError("The Function App rejected the access token. Please sign in again.");
      else if (response.status === 403) setError("The Function App denied this caller. Check its SPA client and pocbackendapi scope.");
      else if (response.status === 502) setError("The Okta Function is unavailable.");
      else setError(await profileErrorMessage(response));
      return;
    }
    setProfile(parseOktaFunctionProfile(await response.json()));
  }

  const signedIn = state?.isAuthenticated === true;
  return (
    <section className="panel session-panel" aria-labelledby="okta-login-heading">
      <div className="panel-heading">
        <span className="eyebrow">02 / Okta Function</span>
        <span className={`status-pill ${signedIn ? "connected" : ""}`}>
          <span className="status-dot" aria-hidden="true" />
          {state === null ? "Initializing" : signedIn ? "Separate session signed in" : "Separate session signed out"}
        </span>
      </div>
        <h2 id="okta-login-heading">Okta-backed API</h2>
        <p className="muted">Next.js only relays this flow&apos;s access token. Function App Easy Auth validates the token; the Function checks the caller and scope. No BFF JWT validation or Entra token is used.</p>
        {auth && <dl className="identity-details">
          <dt>Frontend client ID</dt><dd className="monospace">{auth.options.clientId}</dd>
          <dt>Issuer</dt><dd className="monospace">{auth.options.issuer}</dd>
          <dt>Requested scope</dt><dd>pocbackendapi</dd>
          <dt>Signed-in email</dt><dd>{state?.idToken?.claims.email ?? "Not signed in"}</dd>
        </dl>}
        <div className="actions">
          <button disabled={!auth || busy} onClick={() => void perform(signInForOktaFunction, "Separate sign-in failed. Please retry.")}>
            {signedIn ? "Sign in again for Okta Function" : "Sign in for Okta Function"}
          </button>
          <button className="secondary" disabled={!signedIn || busy} onClick={() => void perform(callProfile, "Unable to call the Okta Function.")}>
            Call Okta-protected Function
          </button>
          {signedIn && <button className="secondary" disabled={busy} onClick={() => void perform(async () => {
            if (!auth) throw new SignInRequired();
            await auth.signOut();
          }, "Sign-out failed. Please retry.")}>Sign out of this flow</button>}
          {signedIn && <Link className="button-link secondary" href="/okta-function/flow">Explore the auth flow <span aria-hidden="true">&rarr;</span></Link>}
        </div>
        <p className="muted">Sign-out revokes this flow&apos;s tokens and ends the shared Okta SSO session. Other already-issued tokens may remain valid until expiry.</p>
        {busy && <p role="status" className="muted">Working on your request...</p>}
        {error && <p role="alert" className="notice error">{error}</p>}
      <div className="response-panel">
        <h3>Okta Function response</h3>
        {profile ? <>
          <p role="status" className="notice success">{profile.message}</p>
          <pre>{JSON.stringify(profile.caller, null, 2)}</pre>
        </> : <p className="muted">Not verified yet. Sign in, then call the Function. Only a successful Function response appears here.</p>}
        <p className="muted">No access token, ID token, secret, or raw Easy Auth principal header is displayed. The ID token is not forwarded to the Function.</p>
      </div>
    </section>
  );
}
