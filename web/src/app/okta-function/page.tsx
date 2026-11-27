import Link from "next/link";
import OktaFunctionPanel from "@/components/okta-function-panel";

export default function OktaFunctionPage() {
  return (
    <main className="app-shell">
      <header className="topbar">
        <Link className="button-link secondary" href="/">Back to both API options</Link>
      </header>
      <div className="hero">
        <span className="eyebrow">Second authentication flow</span>
        <h1>Okta token.<br /><span>Okta Easy Auth.</span></h1>
        <p>A dedicated frontend client signs in through its own authorization server. Its token storage is isolated from the Entra-backed flow.</p>
      </div>
      <OktaFunctionPanel />
    </main>
  );
}
