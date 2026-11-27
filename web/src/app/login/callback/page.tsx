"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { getOkta, getOktaFunction, oktaFunctionStatePrefix } from "@/lib/okta-client";

let callback: Promise<void> | undefined;
export default function Callback() {
  const [error, setError] = useState("");
  useEffect(() => {
    // State selects the SDK instance only; the SDK still verifies state, nonce and PKCE.
    const state = new URLSearchParams(window.location.search).get("state");
    const getClient = state?.startsWith(oktaFunctionStatePrefix) ? getOktaFunction : getOkta;
    callback ??= getClient().then(async (okta) => {
      if (!okta.isLoginRedirect()) throw new Error("Invalid sign-in callback");
      await okta.handleLoginRedirect();
    });
    void callback.catch(() => {
      callback = undefined;
      console.warn("Okta sign-in redirect could not be completed");
      setError("Sign-in could not be completed. Return home and try again.");
    });
  }, []);
  return (
    <main className="callback-page">
      <section className="panel callback-panel">
        <span className="eyebrow">Secure redirect</span>
        <h1>Completing sign-in</h1>
        {error ? <>
          <p role="alert" className="notice error">{error}</p>
          <Link className="button-link" href="/">Return home &rarr;</Link>
        </> : <p role="status" className="muted">Okta is verifying your sign-in. You will return to the app shortly.</p>}
      </section>
    </main>
  );
}
