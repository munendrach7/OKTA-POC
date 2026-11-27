# Diagram assets

The diagrams use original vendor artwork, not redrawn or recolored logos.
Azure icons identify Azure services; the React UI and server are drawn as
application boxes rather than represented by an unrelated Azure service icon.
In the architecture view, one shared Azure Container Apps icon covers both
Next.js UI hosting and API routes. The browser uses a generic window symbol
and remains outside the hosting boundary.

| Local asset | Official source |
| --- | --- |
| `container-apps-environment.svg` | `02989-icon-service-Container-Apps-Environments.svg`, Azure public service icon pack |
| `managed-identity.svg` | `10227-icon-service-Managed-Identities.svg`, Azure public service icon pack |
| `function-app.svg` | `10029-icon-service-Function-Apps.svg`, Azure public service icon pack |
| `entra-id.svg` | `Microsoft Entra ID color icon.svg`, Microsoft Entra architecture icon pack |
| `okta.svg` | The corporate Okta logo and icon served by Okta's official website; not the Developer logotype |

Sources and usage terms:

- [Official Azure architecture icons and permitted documentation use](https://learn.microsoft.com/en-us/azure/architecture/icons/)
- [Official Microsoft Entra architecture icons and usage guidance](https://learn.microsoft.com/en-us/entra/architecture/architecture-icons)
- [Okta](https://www.okta.com/)
- [Official corporate Okta logo asset](https://www.okta.com/content/dam/okta---digital/en_us/images/header/logos/okta.svg)

Icons are used at their original aspect ratios, without cropping, rotation
or color changes. Microsoft permits their use in architectural diagrams
and documentation; all other rights remain with Microsoft. The Okta logo
remains an Okta trademark and is used only to identify its role in the flow.

The [draw.io source](../entra-backed-api.drawio) and
[SVG preview](../entra-backed-api.svg) embed these assets, so they can be opened
offline. Edit the source in diagrams.net and export SVG when changing the
diagram. Keep the step numbers and token labels consistent with the guide.

The same assets are embedded in the
[editable sequence diagram](../entra-backed-api-sequence.drawio) and its
[SVG preview](../entra-backed-api-sequence.svg). The sequence keeps participants,
arrows and validation cards as separate editable objects.

The deployed Okta-backed flow also has an
[editable architecture diagram](../okta-easy-auth-api.drawio) and
[SVG preview](../okta-easy-auth-api.svg), using the same official Okta,
Azure Container Apps and Azure Functions assets.
Its [editable sequence diagram](../okta-easy-auth-sequence.drawio) and
[SVG sequence image](../okta-easy-auth-sequence.svg) use those same assets.
