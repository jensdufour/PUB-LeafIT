# LeafIT House Brand

**Approved house identity and selected tenant customization automation.** This kit represents a fictional worldwide IT consultancy. It contains reusable artwork, an offline asset build, and documented links to supported tenant preview/apply scripts. It is not a generic deployment engine or a claim of Microsoft partnership. Actual domains, account mappings, support contacts, approvals, and live verification remain private. Running the asset build never changes a tenant.

![LeafIT house identity](brand-board.png)

## Identity

Write the name **LeafIT**, with a capital L, I, and T. The descriptor is **Global IT consultancy**. The original symbol combines a leaf silhouette, a circuit-like vein, and a small gold node. It does not imply an environmental certification or a separate sustainability offering.

[brand.json](brand.json) owns the palette and typography. [Build.ps1](Build.ps1) owns the artwork geometry, layouts, export dimensions, and validation. Edit those sources and regenerate; do not independently edit generated logos or PNGs.

| Token | Color | Use |
| --- | --- | --- |
| Green | `#166534` | Primary identity, Microsoft 365 navigation, Company Portal theme |
| Blue | `#0369A1` | Links, secondary actions, and the symbol's folded section |
| Gold | `#EAB308` | Small highlights and separators; not body text on white |
| Ink | `#202426` | Main text and monochrome printing |
| White | `#FFFFFF` | Main surfaces and reversed lettering |
| Mist | `#F3F6F4` | Secondary surfaces and background fallback |

The checked normal-text pairings are white on green (7.13:1), white on blue (5.93:1), ink on white (15.65:1), and ink on gold (8.16:1). They meet WCAG AA's 4.5:1 contrast threshold. This does not make every combination accessible: do not use white text on gold or color alone to convey meaning.

Use **Source Sans 3** for authored collateral, regular-weight body text and semibold headings. The semibold font required to rebuild this kit is bundled; a complete authoring installation is separate. Keep native Microsoft service typography rather than trying to force a custom web font into service interfaces. Segoe UI is the service/document fallback. Use normal letter spacing, sentence case, and short, literal headings.

English is the shared language. Add reviewed Dutch/French or other translations only when the audience requires them. Use precise, advisory language; do not invent offices, legal entities, customer endorsements, certifications, support hours, or partner badges. Worldwide reach does not imply Microsoft 365 Multi-Geo, a different Azure region, or a single licensing usage location for every person.

## Logo Rules

1. Use the primary wordmark on white or mist; use the reversed wordmark on green, blue, or dark surfaces. The monochrome wordmark is for white paper.
2. Use the symbol alone for avatars, favicons, and square account images. The supplied avatar has safe margins for circular cropping. Provide `LeafIT` as the accessible name when the logo conveys identity.
3. Preserve the proportions and colors. Do not rotate, stretch, add shadows, replace the lettering, or attach a Microsoft mark. Leave at least a quarter of the symbol height between the logo and unrelated content in authored layouts.
4. Use the supplied service exports at their intended sizes. In other layouts, keep wordmark letters at least 14 pixels high and the symbol at least 24 pixels high. The 32-pixel favicon is a deliberately simplified use of the symbol.
5. Keep the center/left of backgrounds free for sign-in forms, people, desktop icons, or document content. Do not place additional important text in the image or remove native security information.

The SVG lettering is outlined, so recipients do not need the font installed. The PNG logos have transparent backgrounds. The square collaboration avatar has a white background; backgrounds and the brand board are intentionally opaque.

## Asset Map

| Surface | Asset | Size / Conservative Limit |
| --- | --- | --- |
| Scalable primary wordmark | [logos/leafit-wordmark.svg](logos/leafit-wordmark.svg) | Outlined vector |
| Scalable reversed wordmark | [logos/leafit-wordmark-reversed.svg](logos/leafit-wordmark-reversed.svg) | Outlined vector |
| White-paper monochrome wordmark | [logos/leafit-wordmark-mono.svg](logos/leafit-wordmark-mono.svg) | Outlined vector |
| Square symbol, light surface | [logos/leafit-symbol.svg](logos/leafit-symbol.svg) | Outlined vector |
| Square symbol, dark surface | [logos/leafit-symbol-reversed.svg](logos/leafit-symbol-reversed.svg) | Outlined vector |
| Entra banner and optional header | [exports/entra/banner.png](exports/entra/banner.png) | 245x36; below 10,000 bytes, suitable for the stricter header limit |
| Entra square, light | [exports/entra/square-light.png](exports/entra/square-light.png) | 240x240; below 50,000 bytes |
| Entra square, dark | [exports/entra/square-dark.png](exports/entra/square-dark.png) | 240x240; below 50,000 bytes |
| Entra favicon | [exports/entra/favicon.png](exports/entra/favicon.png) | 32x32; below 5,000 bytes |
| Entra sign-in background | [exports/entra/background.png](exports/entra/background.png) | 1920x1080; below 300,000 bytes; no embedded text |
| Microsoft 365 logo, light surface | [exports/microsoft-365/logo-light.png](exports/microsoft-365/logo-light.png) | 200x48; below 10,000 bytes |
| Microsoft 365 logo, dark/green surface | [exports/microsoft-365/logo-dark.png](exports/microsoft-365/logo-dark.png) | 200x48; below 10,000 bytes |
| Company Portal logo, light surface | [exports/intune/logo-light.png](exports/intune/logo-light.png) | 600x160; below 750,000 bytes |
| Company Portal logo, theme surface | [exports/intune/logo-theme.png](exports/intune/logo-theme.png) | 600x160; below 750,000 bytes |
| Company Portal brand image | [exports/intune/brand-image.png](exports/intune/brand-image.png) | 1600x900; below 1,300,000 bytes |
| Teams/site avatar | [exports/collaboration/avatar.png](exports/collaboration/avatar.png) | 512x512; test the destination's circular crop |
| Meeting background | [exports/collaboration/meeting-background.png](exports/collaboration/meeting-background.png) | 1920x1080; do not pre-mirror the file |
| Desktop wallpaper | [exports/windows/wallpaper.png](exports/windows/wallpaper.png) | 3840x2160; test crop/scaling on the selected devices |
| Lock-screen artwork | [exports/windows/lock-screen.png](exports/windows/lock-screen.png) | Opaque 3840x2160 PNG; below 4,000,000 bytes; isolated v1.1.0 package candidate |
| Blank A4 letterhead artwork | [collateral/letterhead.svg](collateral/letterhead.svg) | 210x297 mm; blank content area, no invented legal details |
| Visual reference | [brand-board.png](brand-board.png) | 1600x1200 |

The letterhead is artwork, not a populated contract or an editable office-document template. Proposal, statement-of-work, onboarding, and support document templates remain follow-up collateral once their content and ownership are selected. Public asset hosting is not implemented. Tenant upload is a separate selected script operation, with actual results recorded privately.

### Lock-Screen Draft

The separate lock-screen image uses the existing ink background, restrained green/blue/gold pattern and a reversed wordmark on the right. Proposed clock, central credential and lower-left status regions remain empty and high-contrast for light native overlays. No clock, fake credentials, security notices, contact details or instructions are baked into the image.

```powershell
& ./branding/Build.ps1 -LockScreenOnly
& ./branding/Build.ps1 -LockScreenOnly -CheckOnly
```

The targeted build writes only the lock-screen export. Offline checks cover 4K dimensions, the house size ceiling, sampled opacity, quiet-region pixels, palette contrast and conservative centered 16:9/16:10/4:3 logo crop margins. Full `-CheckOnly` includes this asset alongside the existing kit. These checks do not prove Windows foreground selection, actual clock/widget placement, sign-in rendering or portrait/ultrawide behavior; those remain device tests or separate artwork variants.

The separate [v1.1.0 package/policy candidate](../endpoint/intune/branding/drafts/1.1.0/desired.json) can be built, tested and previewed through the [endpoint workflow](../endpoint/intune/README.md#version-110-local-draft), without modifying the desktop export, active v1 definition or original package. Its [guarded migration CLI](../endpoint/intune/README.md#migration-cli-adapter) can update the retained unassigned app and policy only after separate exact-preview approval; a completed desktop-staging receipt is not reused. Control-plane staging does not assign the package or prove device delivery. Reconcile current private verification and closed receipts through the [resume checklist](../endpoint/intune/README.md#resume-and-pending-actions) before continuing.

For a mail-client signature, insert the light-surface logo above this text and replace every placeholder locally. Do not deploy the placeholders or publish personal contact data in this repository:

```text
[Name] | [Role]
LeafIT | Global IT consultancy
[Work email] | [Work phone]
[Approved website or support URL]
```

## Service Settings And Rollout

These are desired choices and acceptance gates, not evidence that a service has been changed.

| Area | Desired Choice / Boundary |
| --- | --- |
| Organization and Entra | Display name LeafIT; reviewed privacy contact and published privacy URL. Use the primary banner, light/dark square logos, favicon, and unbranded sign-in background above. Use mist as the fallback background color. Leave username hints empty when guests use the same page. Start with default English branding. Do not introduce custom sign-in CSS. |
| Microsoft 365 | Green navigation, white navigation text/icons, blue accent, and the reversed logo on the green header. Use the light-surface export only where the actual preview has a light background. Confirm the alternate/dark preview and logo destination. Publishing or anonymous image hosting needs its own review. |
| Intune | Organization name LeafIT; green theme; light/theme logo pair and supplied brand image. Resolve real support details and a published privacy URL privately. Confirm platform crops and user-group targeting before application. |
| Nerdio Manager for Enterprise | Reuse this house identity and the existing Entra sign-in branding through the [NMe workload workflow](../nme/README.md). Verify native NMe branding capability and image constraints before upload; do not assume NMM white-label settings apply, inject vendor CSS, rename service identities, or publish images anonymously. |
| Collaboration and devices | Review team/site names, descriptions, avatars, navigation, and synthetic content against the consultancy model. Use the avatar/background/wallpaper only for selected surfaces. Existing file links, group IDs, memberships, and device/security policy behavior must survive cosmetic changes. |
| Accounts and domains | Use the exact reviewed CDX roster as an allowlist, not a license-based selection rule. Keep the Microsoft admin's initial-domain UPN and primary email unchanged. Keep resource candidates outside the employee UPN batch; classify their mailbox types before any separate display-name/email changes. Resolve the destination domain from private inputs. Preserve local parts unless separately reviewed. |

Microsoft Graph PowerShell owns supported cloud-only UPN/profile and Entra/Intune changes. Exchange Online PowerShell owns supported primary SMTP and email-alias changes for mail-enabled recipients; Graph `proxyAddresses` is not a writable email-management interface. Inspect cloud/synchronized ownership before choosing a command. Preserve the existing object IDs, licenses, role assignments, aliases required for service routing, and security policy behavior. Never change licensing usage locations merely to match the fictional organization chart.

Domain readiness, default-domain selection, employee UPNs, primary email, group/resource email, and SharePoint hostnames are separate gates. Read the current target before previewing changes. Verify mail authentication, including actual DKIM signing and the reviewed DMARC policy/reporting destination, rather than treating DNS CNAMEs as proof of signing. Extend named-TXT support in the existing DNS owner when needed; do not publish a guessed DMARC record. Pilot user changes and test sign-in, Outlook, Teams, OneDrive links/sync, mobile clients, and the retained admin sign-in before a wider batch. A new UPN can change a OneDrive path and invalidate links.

A custom email domain does not rename SharePoint. Any SharePoint/OneDrive hostname rename needs a separate availability/eligibility review, dependency inventory, maintenance window, approval, and recovery assessment; it is not a reversible cosmetic toggle. Do not create a new forest or introduce Multi-Geo for branding. Retain existing shared DNS and AD infrastructure.

`TARGET_DNS_ZONE_NAME` is the custom sign-in/email and public-DNS domain. The existing initial `.onmicrosoft.com` domain remains for native identity/routing requirements; it is not the destination of the employee/group custom-domain migration and must not be deleted or replaced for that work. SharePoint continues to use its native `*.sharepoint.com` hostname unless a separate hostname migration is explicitly selected. A new `.onmicrosoft.com` prefix and a SharePoint maintenance window are not prerequisites for custom email or sign-in addresses.

Keep service implementations in the established workload/service layout when selected, without creating empty scaffolding now:

| Owner / Location | Responsibility |
| --- | --- |
| This `branding/` kit | Shared originals, service exports, tokens, local validation, and reapply documentation |
| [identity/entra/Deploy-Branding.ps1](../identity/entra/Deploy-Branding.ps1) | Implemented default Entra branding, real-locale bootstrap, default plus `en-US` owned text/color preview, default image upload, readback, repeat-apply comparison |
| [identity/users/desired.json](../identity/users/desired.json) and [identity/users/Deploy.ps1](../identity/users/Deploy.ps1) | Implemented logical persona scope and guarded pilot/bulk UPN, company-name, and user-mailbox SMTP coordination; missing personas/mailboxes are prerequisites, not silently created |
| Existing [infra/dns/zone.bicep](../infra/dns/zone.bicep) | Public DNS records through the existing foundation deployment; no registrar or Entra mutation as a side effect |
| [collaboration/exchange/Initialize-Session.ps1](../collaboration/exchange/Initialize-Session.ps1) | Implemented explicit native Exchange connection and target/organization readback; scripts never ask for credentials in chat |
| [nme/desired.json](../nme/desired.json), [nme/Initialize.ps1](../nme/Initialize.ps1), and [nme/main.bicep](../nme/main.bicep) | Target/brand-aware automated discovery, pinned vendor package, provider registration, preview and explicit resource deployment; initialization, consent, native portal branding, and hardening acceptance remain distinct stages |
| [collaboration/groups/Deploy.ps1](../collaboration/groups/Deploy.ps1) | Implemented literal group-name/description replacement and Microsoft 365 group SMTP/alias migration; Graph owns supported metadata and native Exchange owns mail, using the shared brand definition |
| [collaboration/sharepoint/Deploy.ps1](../collaboration/sharepoint/Deploy.ps1) | Native certificate-authenticated site/OneDrive discovery, literal site-title reconciliation, and separate hostname readiness/preview/scheduling gates; no arbitrary document, page, or application URL rewrite |
| [endpoint/intune/Deploy-Branding.ps1](../endpoint/intune/Deploy-Branding.ps1) | Company Portal name-only beta writer, original-setting/assignment verification, and explicit read-only preservation-stop resume; not a device or policy deployer |
| Future collaboration services | Resource-recipient migration, SharePoint theme/content, independent Teams/channel customization, and synthetic-content recreation are not implemented by the group or user-mailbox scripts |
| [endpoint/intune/README.md](../endpoint/intune/README.md), [endpoint/intune/Discover.ps1](../endpoint/intune/Discover.ps1) and [endpoint/intune/Policies.ps1](../endpoint/intune/Policies.ps1) | Implemented GET-only discovery, native policy/Store-app catalog, local brand packaging and guarded unassigned apply/migration/readback/receipt closure. Target results stay private; assignments, enrollment, EDR connector/bootstrap and device acceptance remain separate gates |

Tenant-specific roster counts, read-only observations, denied reads, and approvals belong under ignored `private/branding/`, not in this public guide. Keep actual tenant IDs, domains, and private inputs in ignored `.env`; resolve runtime mappings privately. Missing permission is unknown state, not an absent configuration. Asset approval does not authorize tenant writes, new consent, hosting, account/domain changes, or policy changes.

## Reapply To Another Tenant

This is a **selected-configuration reapply**, not restoration of the previous tenant. A new tenant generates new object IDs. The scripts resolve the current domain and logical aliases from that target and never consume an old target's plan as apply input. Keep each target's `.env` and ignored evidence separate, preferably in a new working copy. Never replace the current target configuration merely to test a new tenant.

### One Naming Entry Point

[Deploy.ps1](Deploy.ps1) reuses the existing Entra, group/mail, Company Portal, SharePoint and subscription owners. It uses the dedicated naming certificate, verifies the configured target, runs live discovery and readback automatically, and writes one minimized outcome under ignored `private/branding/workflow-*.json`. Default execution previews; normal apply never creates permission grants or schedules a hostname rename.

```powershell
& ./branding/Deploy.ps1 -CheckOnly
& ./branding/Deploy.ps1
& ./branding/Deploy.ps1 -Apply
& ./branding/Deploy.ps1 -Apply
```

For an authorized new target, populate its existing private identity/domain inputs, authenticate the bootstrap operator to that exact target, and run `& ./branding/Deploy.ps1 -Bootstrap -Apply`. This explicit option creates/reuses the documented naming app, grants, and local certificate, and captures the current source organization name privately when absent. Later routine runs use the certificate without browser sign-in. Credential renewal or a different execution account needs an authorized bootstrap, not a copied private key or another tenant's evidence. Existing employee/persona creation, licensing, tenant/domain bootstrap, user migration acceptance, and real client journeys remain separate requirements.

The result deliberately remains `IncompleteWithExplicitBlockers` when an owner fails, the organization name is read-only, an explicitly selected hostname migration lacks readiness, or an unimplemented surface remains. With no separate SharePoint prefix, hostname status is `NotRequested` and is not a blocker for custom-domain migration. `NoChange` for a supported owner is not a claim that every Microsoft 365 theme, avatar, signature, page, document, or product has been rebranded. Unsupported arbitrary content is reported explicitly. A second eligible tenant still needs its own acceptance proof.

Native SharePoint uses Microsoft.Online.SharePoint.PowerShell **16.0.27709.12000** on Windows. Install it once with `Install-Module -Name Microsoft.Online.SharePoint.PowerShell -RequiredVersion 16.0.27709.12000 -Repository PSGallery -Scope CurrentUser`. The owner imports its exact module path through Windows PowerShell compatibility and resolves the nonexportable certificate inside that process's current-user store; no PFX export or default-browser dependency is needed.

### Coverage And Prerequisites

| Component | Reapply Contract |
| --- | --- |
| Brand artwork | Rebuilds offline from versioned colors, geometry, and the pinned bundled font. |
| Default Entra branding | Stable Graph v1.0. Bootstraps `en-US` with the documented localization-create API when no default exists; this also creates the default. Reserved IDs `0`/`default` cannot be used as create input. The same three owned text/color fields are reconciled on an existing `en-US` override so later brand edits cannot leave it stale. Other locales and unrelated properties are preserved. Default stream uploads are verified against the PNG bytes. |
| User UPN/company/SMTP | The approved fictional logical catalog must exist as unique, licensed, enabled cloud-only member accounts with ready cloud-owned user mailboxes. A new CDX tenant must be seeded from its approved baseline, or another reviewed identity/mailbox bootstrap must run first. Account creation, password delivery, MFA, license assignment, and mailbox provisioning are not implemented here. Existing target IDs/licenses/roles and aliases are preserved during updates. |
| Microsoft 365 groups | Requires reviewed private `TARGET_PREVIOUS_ORGANIZATION_NAME`, the existing initial domain, and the verified private destination domain. Replaces only literal previous-brand text in supported display names/descriptions. Mail scope is cloud-owned, non-role-assignable Unified groups using the initial or destination domain; other recipients require their own implementation. Old SMTP/MOERA and non-SMTP addresses survive. IDs, memberships, owners, security/visibility settings, and dynamic rules are verified unchanged. Teams client appearance, site titles, avatars, and channels are separate acceptance checks. |
| DNS | Bicep remains the sole Azure DNS definition owner. Optional `namedTxtRecords` in ignored `private/dns/records.json` use `{ "name": "<relative-owner>", "values": ["<complete-reviewed-value>"] }`, alongside the existing apex/MX/CNAME inputs. Named values are limited to one DNS string each, 255 UTF-8 bytes. Existing conflicting sets are rejected rather than replaced. Default omission preserves the existing behavior. Registrar/Entra verification still require their documented bootstrap. |
| Company Portal / SharePoint names | The feature-scoped owners reconcile selected existing Portal profile names and literal old-brand SharePoint site titles, preserving unrelated configuration and assignments/site identity. Native site/OneDrive discovery and hostname gates are automated; actual hostname scheduling is an explicit separate operation, not implied by a title change. |
| Other service surfaces | Tenant organization display name is read-only through Graph; verify it automatically and use the supported administration UI for a mismatch. Microsoft 365 themes, arbitrary collaboration content, avatars/signatures, and resource-recipient conversion remain outside these writers. Keep their desired choices above and implement/approve each supported owner separately. |

Use the [root licensing prerequisites](../README.md#product-licensing) for the narrow selected feature set. Do not buy, assign, or remove licenses merely because a script exists. A fresh operator also needs domain ownership, existing Azure access, supported Graph scopes/Entra roles, and Exchange recipient-management rights. These are not furnished by a clone. Read-only discovery requires the permissions to read users, domains, dynamic group rules, and directory role assignments; writes additionally require supported user/branding permissions and roles. Never grant a new app, certificate, scope, or role as a side effect of apply.

Use PowerShell 7.6 on Windows for the complete kit; the installed/tested modules are Az.Accounts 5.3.3 or later, Microsoft.Graph.Authentication 2.37.0 or later, and ExchangeOnlineManagement 3.9.2 or later. The scripts load these installed modules and do not install dependencies automatically. New runtimes/module versions need their own focused checks. DNS also requires the existing foundation's Az/Bicep prerequisites.

### Offline Checks

These checks do not load private target inputs or contact a tenant:

```powershell
& ./branding/Build.ps1 -CheckOnly
& ./identity/entra/Deploy-Branding.ps1 -CheckOnly
& ./collaboration/exchange/Initialize-Session.ps1 -CheckOnly
& ./collaboration/groups/Deploy.ps1 -CheckOnly
& ./identity/users/Deploy.ps1 -CheckOnly
& ./identity/users/Test-Pilot.ps1 -CheckOnly
& ./infra/Deploy-Foundation.ps1 -CheckOnly
& ./infra/Set-SubscriptionName.ps1 -CheckOnly
```

The account checks cover exact alias uniqueness, protected admin exclusion, unsafe/synchronized/resource/missing-user rejection, destination address collisions, SMTP-alias preservation, narrowly permitted SIP-to-UPN alignment, no-change planning, and distinct client-validated versus risk-accepted acknowledgement. Missing or contradictory acknowledgement is rejected. The DNS checks cover optional named TXT data, segmentation, duplicates, and DMARC value shape. They do not prove live mailbox API compatibility, client behavior, end-to-end provisioning, or another tenant's readiness.

### Target Sequence

1. **Bootstrap and verify the target.** Populate only the new working copy's private inputs, obtain its required licensing and approved baseline personas, and follow [Target Sign-In](../README.md#target-sign-in). Verify the domain is owned, verified, authoritative in Exchange, and has reviewed service records. `identity/Target.ps1` validates target IDs and the retained Azure context. Graph can use an existing matching SDK context or the existing target Azure identity's Graph token; it never requests new consent or silently switches to a different context.
2. **Preview and apply default branding.** Run the commands below after approval; keep the resulting plan and verification under the target's ignored private folder. The default branding's color/text and six image streams, plus the same text/color properties on an existing `en-US` override, are the only owned settings. No custom CSS, policy, licensing, contact URL, or organization-name change is implied.
3. **Authenticate Exchange and preview the pilot.** Use Exchange's own modern-authentication flow directly. A valid Azure-resource or Graph token is not sufficient evidence of Exchange authorization. For a new interactive session, the initializer explicitly opens Microsoft's device-login page in **Microsoft Edge Beta** and starts native Exchange device authentication. Edge Beta must be installed; the script does not change the default browser or silently use another browser. Enter the terminal's device code and complete credentials/MFA directly in Edge Beta, never in chat. Existing verified sessions are reused. The initializer requires the connection tenant plus one matching authoritative accepted domain, and rejects a returned organization GUID if it is malformed or differs; an omitted optional organization GUID is not evidence of a different tenant. Wrong-tenant or ambiguous sessions are rejected, not silently disconnected/switched. Browser cookies are never used as tenant-targeting proof.
4. **Apply and test the pilot, then authorize bulk separately.** The script changes and verifies primary SMTP before the UPN/company update, retaining SMTP aliases, roles, and license settings. It does not blindly retry partial work or roll back mailbox/OneDrive changes automatically. Test the selected persona's sign-in, Outlook/OWA, send/receive, Teams, OneDrive links/sync, and mobile access; retain the protected admin sign-in. A wider apply requires either actual operator-confirmed client validation or explicit acceptance of the remaining unverified-client risk. Both paths still require matching target-specific pilot API proof and a converged pilot. A repeat bulk apply after convergence must be `NoChange`.

```powershell
& ./identity/entra/Deploy-Branding.ps1
& ./identity/entra/Deploy-Branding.ps1 -Apply
& ./identity/entra/Deploy-Branding.ps1 -Apply
```

```powershell
& ./collaboration/exchange/Initialize-Session.ps1
& ./collaboration/exchange/Initialize-Session.ps1 -Connect -Interactive
& ./identity/users/Deploy.ps1 -Batch Pilot
& ./identity/users/Deploy.ps1 -Batch Pilot -Apply
& ./identity/users/Test-Pilot.ps1 -OpenSignIn
```

The read-only [identity/users/Test-Pilot.ps1](../identity/users/Test-Pilot.ps1) resolves the applied pilot in the current target, checks identity/mailbox/client readiness, and optionally opens Outlook sign-in with its address hint in an InPrivate Edge Beta window. It does not reuse the admin browser session, read/reset passwords, alter MFA/policy, send mail, provision OneDrive, or mark client acceptance complete. Its ignored `pilot-client-preflight.json` evidence distinguishes server readiness from interactive validation and never authorizes bulk apply. Complete sign-in/MFA directly in Microsoft, verify that the session is the pilot, then test mail send/receive, Teams, OneDrive and the selected desktop/mobile clients. If those sessions or devices are unavailable, retain the unverified gate rather than substituting admin API success.

After actual pilot client validation, not merely a successful API response:

```powershell
& ./identity/users/Deploy.ps1 -Batch All
& ./identity/users/Deploy.ps1 -Batch All -Apply -PilotClientValidated
& ./identity/users/Deploy.ps1 -Batch All -Apply
```

If an authorized operator explicitly chooses to proceed with named client checks still unverified, use this distinct acknowledgement instead of claiming the tests passed:

```powershell
& ./identity/users/Deploy.ps1 -Batch All
& ./identity/users/Deploy.ps1 -Batch All -Apply -AcceptUnverifiedPilotClients
& ./identity/users/Deploy.ps1 -Batch All -Apply -AcceptUnverifiedPilotClients
```

`-AcceptUnverifiedPilotClients` is not a default or a substitute for testing. Record the operator decision and unresolved client checks privately before using it. It does not permit skipping the pilot API proof, target/domain verification, collision checks, address/license/role safeguards, or admin/resource exclusions. Do not combine it with `-PilotClientValidated`. Reports keep completed client validation separate from accepted unverified risk, and server/API success alone still does not make a client test pass.

Run these in the same target-authenticated PowerShell process. The Exchange connection remains for the subsequent commands; Graph sessions created by the scripts are disconnected afterward, while a pre-existing matching Graph context is preserved. To disconnect the Exchange session you opened when finished, use `Disconnect-ExchangeOnline -Confirm:$false`. Do not use an unverified cached connection or copy a previous tenant's private outputs into the new target.

Review DNS named TXT values privately before using the existing [foundation workflow](../README.md#infrastructure-entry-point). There is deliberately no deployable DMARC policy/reporting mailbox in the public source. Verify actual DKIM enablement through Exchange before claiming mail authentication works; selector CNAMEs alone are insufficient. Edge Beta/native device authentication and operator client acceptance or explicit risk acceptance are manual decisions, not outcomes to infer from a successful API call.

The mailbox writer requires the Exchange Online `EmailAddresses` parameter. It promotes exactly one uppercase `SMTP:` primary, demotes the prior primary to a lowercase `smtp:` alias, and retains existing address types at that stage. It does not rely on `Set-Mailbox -PrimarySmtpAddress` being exposed by a cloud session. A fresh address-set comparison before replacement rejects concurrent changes; readback must confirm the primary and every prior address before the UPN is advanced. A second mailbox read after the UPN update must retain SMTP aliases and other address types. The only permitted replacement is a prior `sip:<old-UPN>` with exactly `sip:<desired-UPN>` for the same user: Microsoft services can align SIP with a changed UPN. Do not restore a stale SIP identity or interpret that expected alignment as a lost SMTP alias. Other SIP/address changes are rejected. This is not a transactional lock across Exchange and Graph, so inspect any partial failure before resuming.

### Group Branding

Set the previous organization name only in the ignored private `TARGET_PREVIOUS_ORGANIZATION_NAME` input. Desired branding continues to come from [brand.json](brand.json). The default group preview needs an existing verified native Exchange session; `-NamesOnly` can preview/apply supported Graph metadata without changing mail. Neither mode signs in interactively, grants consent, creates groups, changes users, or modifies memberships. Unsupported recipients, synchronized objects, role-assignable groups, address collisions, unknown mailbox ownership, and concurrent address changes stop the operation.

```powershell
& ./collaboration/groups/Deploy.ps1 -NamesOnly
& ./collaboration/groups/Deploy.ps1 -NamesOnly -Apply
& ./collaboration/exchange/Initialize-Session.ps1 -Connect -Interactive
& ./collaboration/groups/Deploy.ps1
& ./collaboration/groups/Deploy.ps1 -Apply
& ./collaboration/groups/Deploy.ps1 -Apply
```

Mail local parts and Exchange aliases retain their existing values unless they contain the literal previous brand, which is replaced with the desired name. Every prior address remains, including the initial-domain routing address. Review the minimized private plan before applying. Plans, before-state, and verification stay under ignored `private/collaboration/groups/`. A failed readback is not a rollback; inspect the current group before resuming. Verify actual Teams/client appearance separately from directory convergence.

### Automated Permissions

[permissions.json](permissions.json) is the reviewed permission definition for the dedicated single-tenant naming app. [Initialize-Session.ps1](Initialize-Session.ps1) previews by default; explicitly approved `-Apply` creates/reuses that app, generates a six-month RSA/CSP certificate in the Windows current-user store, grants missing application permissions and service roles, and verifies readback. It rejects duplicate/unmanaged app matches and preserves unrelated grants and public keys. No client secret or private-key export is created. Only the naming client ID and certificate thumbprint are written to ignored `.env`; bootstrap evidence stays private. Repeated bootstrap adds no duplicate app, key, permission, or role. Approved bootstrap renews missing or near-expiry local credentials without deleting old keys.

| Service | Application Permission / Role | Purpose And Scope |
| --- | --- | --- |
| Graph organization | `Organization.ReadWrite.All` | Existing sign-in branding and organization readback. The native SDK exposes a display-name parameter, but the service rejects that field as read-only; permission is not evidence of write support. |
| Graph collaboration | `Group.ReadWrite.All`, `Application.Read.All`, `Sites.ReadWrite.All` | Owned group metadata, membership/owner preservation reads, application URL dependency inventory, and supported SharePoint discovery/content operations. No user or license writer is granted. |
| Graph Intune | `DeviceManagementServiceConfig.ReadWrite.All` | Company Portal customization and its readback. This is a tenant-wide capability, not permission to deploy unrelated enrollment, device, security, or assignment changes. |
| Exchange | `Exchange.ManageAsApp` plus **Exchange Recipient Administrator** | Native certificate-authenticated group recipient/address management. The role can manage other recipients technically; code scope remains the reviewed Unified groups. Global/Exchange Administrator is not assigned. |
| SharePoint | Native SharePoint `Sites.FullControl.All` plus **SharePoint Administrator** | Native tenant/site inventory, branding and hostname-rename operations. These are tenant-wide capabilities; hostname changes still require approved destination/schedule inputs and supported native validation. |

The bootstrap operator needs the documented delegated Graph `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, and `RoleManagement.ReadWrite.Directory` capabilities and the corresponding administrator authority. An already authorized legacy delegated directory capability may satisfy the service, but this workflow does not newly grant it. The naming app itself receives neither `RoleManagement.ReadWrite.Directory` nor `Directory.ReadWrite.All`, and no Global Administrator role. API grants are explicit bootstrap changes, not hidden side effects of preview. Grant approval does not authorize unrelated policy, license, device, or content changes.

```powershell
& ./branding/Initialize-Session.ps1 -CheckOnly
& ./branding/Initialize-Session.ps1
& ./branding/Initialize-Session.ps1 -Apply
& ./branding/Initialize-Session.ps1 -Connect
```

Sources: [Graph application permission grants](https://learn.microsoft.com/graph/api/serviceprincipal-post-approleassignments), [directory role assignments](https://learn.microsoft.com/graph/api/rbacapplication-post-roleassignments), [native Exchange certificate authentication and supported roles](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2), and [native SDK organization-name parameter](https://learn.microsoft.com/powershell/module/microsoft.graph.identity.directorymanagement/update-mgorganization).

### Company Portal Name Safety

[The Company Portal naming writer](../endpoint/intune/Deploy-Branding.ps1) is a separate beta feature, not the device/policy deployer. It discovers the default profile, previews owned name changes, and compares all unrelated settings and assignments. The beta endpoint resets `showConfigurationManagerApps`, `showDisplayNameNextToLogo`, and `companyPortalBlockedActions` when omitted; the naming payload must carry their exact prior values. Do not resubmit unrelated logos or whole profiles to compensate. Current service metadata does not describe this entity, so live preservation and repeat-run checks are required before declaring a target supported.

A private `branding-preservation-stop.json` blocks further `-Apply` calls after a preservation/verification stop. Retain the original baseline and exact current readback under ignored `private/endpoint/intune/`; a current desired name alone is not proof that the original update preserved settings. After explicit operator resume approval, run `& ./endpoint/intune/Deploy-Branding.ps1 -ResumeVerifiedStop`. This is read-only against the tenant: it checks the original target/profile, restored unowned fields, desired names and original assignment proof before marking the retained stop `ResolvedAfterReadback`. It neither deletes the recovery evidence nor accepts a new baseline. Apply remains separate and must repeat as NoChange. Assignment comparison serializes explicit arrays, including `[]`, sorts by assignment ID, and rejects missing or changed targets. Current-target verification does not replace clean-tenant acceptance for this beta surface.

### Manual Tenant Name

The desired tenant **Name** is the complete `name` value in [brand.json](brand.json). It applies to every replacement tenant, regardless of its initial display name. Discover the organization by its privately configured tenant ID and compare the complete name, including casing; do not replace a particular old brand or require `TARGET_PREVIOUS_ORGANIZATION_NAME` for this property. That separate input remains relevant to literal group and subscription-label migrations and must not be overwritten after a tenant-name change.

For the tenant display name, [the Entra deployer](../identity/entra/Deploy-Branding.ps1) provides `-NameOnly` as automated read-only verification. A match returns `NoChange`; a mismatch reports `BlockedReadOnlyOrganizationName` and `ManualNameChangeRequired = true`, never success or another unsupported write attempt. The result includes `DesiredOrganizationName`, not the tenant's previous name. The Graph service treats `organization.displayName` as read-only even though the generated SDK exposes a parameter; broader grants do not fix it. The documented [organization update API](https://learn.microsoft.com/graph/api/organization-update?view=graph-rest-1.0) does not list this property as writable.

**Tenant Name is a manual bootstrap step for every new tenant.** Verify the tenant ID, open **Entra ID > Overview > Properties > Name**, set the complete desired name from the brand definition, and save it manually. Then rerun the read-only verification below in the existing target-authenticated PowerShell session. This requirement does not depend on the initial name. The unverified browser writer and its dependencies have been retired; no Node.js, Playwright, browser-debugging session, hidden portal API, retired Azure AD Graph, or additional write grant is required for this step. A changed logo or portal cache is not name-change evidence. This name change does not rename verified domains, user sign-ins, or SharePoint hostnames.

```powershell
& ./branding/Initialize-Session.ps1 -Connect
& ./identity/entra/Deploy-Branding.ps1 -NameOnly
```

### Remaining Service Gates

The separate [subscription-label script](../infra/Set-SubscriptionName.ps1) previews literal previous-brand replacement in the existing Azure subscription display name. Use `-Apply` only for an approved cosmetic label change, then `-VerifyOnly` for read-only convergence checks. An accepted request with unchanged readback remains pending, not verified; an unverified earlier write blocks another rename request. Repeat apply proves NoChange only after the label converges. The script uses the documented `Microsoft.Subscription/rename` operation, verifies target IDs/state/policies, and preserves the rest of the label. It does not transfer the subscription, change billing/legal details, rename resource groups/resources, or switch context. Private before-state and verification remain under ignored `private/branding/`.

SharePoint/OneDrive hostname changes require a reviewed destination prefix, confirmed availability and eligibility, site/OneDrive and application dependency inventory, the native SharePoint management tools, and an explicit maintenance window. Keep the actual prefix and schedule in ignored private inputs. Review Microsoft's current limitations, original-domain routing, deleted/locked sites, Multi-Geo history, hard-coded links, SPFx/application URLs, and client behavior before scheduling. No automatic fallback prefix, guessed maintenance time, tenant recreation, or blanket enterprise-application URL rewrite is permitted. Do not overlap UPN changes with the rename; changing back to the original hostname is unsupported. Use the supported native preview before any separately reviewed scheduled operation, then verify rename status and affected services. Adding a custom email domain alone never completes this migration.

The native SharePoint owner reads reviewed `TARGET_SHAREPOINT_DOMAIN_PREFIX` and ISO-8601 `TARGET_SHAREPOINT_RENAME_AT` inputs from ignored `.env` only for a separately selected SharePoint/OneDrive hostname migration; it never derives them from the custom email domain. With no prefix, it reports `NotRequested`, skips destination-domain validation, and preserves existing URLs. An explicitly selected migration requires the destination `.onmicrosoft.com` domain already verified in the target and a schedule more than 24 hours and no more than 30 days away. Normal runs discover sites and reconcile titles when applying. If hostname inputs pass, native `Start-SPOTenantRename -WhatIf` remains a preview, not proof of end-to-end eligibility or recovery. Only an explicitly approved `& ./branding/Deploy.ps1 -Apply -ScheduleHostnameRename` may submit the native job. Private intent is written before submission; an existing intent prevents blind resubmission. Submission is not convergence. Until the authoritative root hostname changes, the result remains pending; complete dependency/eligibility and real client acceptance remain required, and no hostname scheduling is implied by successful cosmetic applies.

Microsoft 365 themes, avatars, signatures, pages/documents, and device artwork need their own supported owner and current target readback. Denied reads remain unknown, not absent. Do not grant consent, change licensing/security policies, invent support/privacy URLs, or publish anonymous image hosting as a side effect of a branding review. Reuse the approved exports and existing access; obtain native administrator sign-in and any missing prerequisites explicitly.

### Evidence And Recovery

Each run records minimized plans/status under ignored `private/branding/`, `private/collaboration/`, or `private/identity/users/`. Apply snapshots retain the owned previous user/mail settings and role/license checks; these are private recovery evidence, not reusable desired state. The user apply writes no deletion, password, membership, license, device, or access-policy operations. It stops if role/license state differs during readback. The admin identity and resource-account exclusions remain explicit. If an account fails partway, inspect its current UPN, primary SMTP and aliases before resuming; do not assume that an exception undid the earlier SMTP update.

UPN reversal does not necessarily restore OneDrive links, sync/client caches, sessions, or downstream application behavior. Branding before-state JSON records prior owned properties/hashes, not a full backup of old images. Obtain any required prior artwork before overwriting it. DNS records are not registrar recovery, and configuration recreation does not recover passwords, MFA, mailbox data, device trust, or historical demo content.

A second eligible clean/baseline tenant must pass the same preflight, independent bootstrap, apply/readback, real client journeys, and no-change repeated apply before this subset is described as verified across tenants. The absence of a hard-coded old ID is necessary but is not proof of full portability. Do not claim that the entire showcase can be rebuilt today.

## Rebuild And Check

From the repository root, use PowerShell 7.6 on Windows. No Azure, Graph, tenant inputs, global font installation, package installation, or network access is needed:

```powershell
& ./branding/Build.ps1
& ./branding/Build.ps1 -CheckOnly
```

The build replaces only its defined generated artwork. `-CheckOnly` does not write files. Both modes verify the bundled font/license checksums, text contrast, asset dimensions and conservative upload limits, nonblank PNG sampling, logo transparency, and self-contained outlined SVGs. The checked byte limits are deliberately conservative decimal values. Review the board and small-size logos after a design change; automated validation cannot approve aesthetics, destination cropping, or live service behavior. PNG regeneration is tested for repeatability on the same Windows/System.Drawing environment; cross-platform raster equivalence is not promised.

The bundled **Source Sans 3 Semibold** is from [Adobe's pinned public source revision](https://github.com/adobe-fonts/source-sans/tree/87b37a2daaed80fcb8e8ccb0085c4d72ddade12e). Its required [source/OFL.txt](source/OFL.txt) redistribution license is retained alongside [source/SourceSans3-Semibold.ttf](source/SourceSans3-Semibold.ttf). The font is loaded privately by the build and is not installed system-wide. Microsoft service licensing, upload permissions, and deployment acceptance are separate from this font license and local asset validation.

Service requirements reviewed 2026-10-15: [Entra company branding](https://learn.microsoft.com/entra/fundamentals/how-to-customize-branding), [Microsoft 365 organization theme](https://learn.microsoft.com/microsoft-365/admin/setup/customize-your-organization-theme), [Intune Company Portal](https://learn.microsoft.com/intune/app-management/configuration/configure-company-portal), [UPN/OneDrive effects](https://learn.microsoft.com/sharepoint/upn-changes), and [SharePoint hostname renaming](https://learn.microsoft.com/sharepoint/change-your-sharepoint-domain-name). Recheck these requirements and the live service previews before publishing.