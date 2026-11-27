"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { getOkta, getOktaFunction, oktaFunctionStatePrefix } from "@/lib/okta-client";

let callback: Promise<void> | undefined;
export default function Callback() {
  const router = useRouter();
  const [error, setError] = useState("");
  useEffect(() => {
    const parameters = new URLSearchParams(window.location.search);
    const state = parameters.get("state");
    callback ??= (async () => {
      if (state?.startsWith(oktaFunctionStatePrefix)) {
        const okta = await getOktaFunction();
        if (!okta.isLoginRedirect()) throw new Error("Invalid sign-in callback");
        await okta.handleLoginRedirect();
        return;
      }
      const code = parameters.get("code");
      if (!code || !state) throw new Error("Invalid sign-in callback");
      window.history.replaceState(null, "", "/login/callback");
      const path = await (await getOkta()).completeLogin(code, state, parameters.get("iss") ?? undefined);
      callback = undefined;
      router.replace(path);
    })();
    void callback.catch(() => {
      callback = undefined;
      console.warn("Okta sign-in redirect could not be completed");
      setError("Sign-in could not be completed. Return home and try again.");
    });
  }, [router]);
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
