# Intune And Endpoint Branding

**Scope, naming and delivery approval covers local preparation and GET-only discovery, not implicit deployment.** The native [policy catalog](policies.json) and [policy runner](Policies.ps1) now implement separate exact-preview approval, unassigned staging, readback, repeat apply and receipt closure. Branding content retains its separate package/migration workflow below. Assignments, connectors, licensing changes, enrollment and device actions remain separate gates; successful control-plane staging is not proof of device delivery.

## Implemented Unassigned Catalog

[policies.json](policies.json) is independent of the active and migration branding definitions. It contains native Windows/Cloud PC, physical-Windows, AVD multi-session, Link, macOS, corporate iOS/Android, personal-mobile MAM and Store-app definitions. [Policies.ps1](Policies.ps1) reuses the native ownership writer and shared target lock rather than introducing another reconciliation engine. Target identities, approvals, journals, rejection evidence and actual deployment results belong only in ignored private evidence, not this guide.

| Branch | Implemented Definition |
| --- | --- |
| Corporate Windows / Cloud PC | OS/firewall/AV compliance with seven-day grace; Defender antivirus plus a nonoverlapping catalog companion; firewall; eight ASR rules, Network Protection and Controlled Folder Access in audit; curated SmartScreen/UAC hardening; Chromium Edge protection; user-scoped Office internet-macro protection; separate device/user OneDrive controls; pilot/broad update rings and Windows 11 25H2 targeting. |
| Physical Windows only | Additional TPM/Secure Boot/encryption compliance, BitLocker requirement and recovery-password rotation, TPM-backed Hello, and Credential Guard without UEFI lock. Actual escrow, recovery, authentication, hardware and restart acceptance remain mandatory before assignment. |
| AVD multi-session / Link | Separate AVD OS compliance and supported catalog quality-update subset; separate Link Device Health assessment only. No ordinary AVD update ring or Link local app/script/antivirus policy. Nerdio retains host/image maintenance ownership. |
| Corporate Mac / mobile | Native Mac compliance, Apple catalog passcode group, firewall, Gatekeeper, Defender AV and FileVault definitions; corporate iOS compliance/passcode/data protection; fully managed Android compliance/passcode/Verify Apps. Apple/Google bootstrap, Defender installation/onboarding and actual recovery remain prerequisites. COPE, dedicated Android and AOSP are not silently treated as fully managed devices. |
| Personal mobile / Windows apps | Separate unmanaged-only iOS/Android core-Microsoft-app MAM policies; app PIN/encryption/corporate-data egress, without MDM enrollment. Company Portal and Windows App use metadata-only Microsoft Store delivery; no installer upload. Review all service conditional-launch defaults, including offline selective-wipe behavior, before any MAM assignment. |

The EDR definition intentionally retains `CurrentTargetDefenderConnectorAndSecretSafeReadback` as a deployment gate. Antivirus is not onboarding or sensor acceptance. Resolve the current target's supported connector/entitlement and policy-permitted readback before selecting EDR execution; never replay an old onboarding blob or fetch secret-bearing packages merely to complete a checklist. No assignments are implemented by this runner.

**Applicability is intent, not enforcement.** Scenario metadata and descriptions do not exclude BYOD or multi-session devices. Before assignment, implement explicit corporate ownership, edition/build and workload targeting and verify settings ownership against existing MDM/GPO/vendor policies. `All devices` without those controls is not a corporate-only target. User-scoped Office/OneDrive settings need separately reviewed user assignments constrained to eligible devices.

The curated hardening definition is not the full Microsoft Windows baseline and does not claim baseline-version equivalence. Keep one configuration owner per setting. ASR audit promotion, local-administrator membership changes, modern-authentication service policies, Known Folder Move, driver/firmware rollout, additional app installation, default enrollment/MDM scope and premium features remain separate selected changes, not automatic follow-up writes.

### Policy Preview And Apply

Use PowerShell 7.6 in the existing target-verified Azure/Graph process. The runner never signs in, switches context or grants permissions. Native configuration and app write capabilities must already exist. Read-only tenant SKU checks establish active Intune staging eligibility only; they do not prove individual users/devices hold every feature entitlement. Follow [licensing and bootstrap gates](#licensing-and-bootstrap-gates) before assignments.

```powershell
& ./endpoint/intune/Test.ps1 -Policies
& ./endpoint/intune/Policies.ps1
```

The default command performs GET-only discovery/readback and writes a private preview. Review exact proposed fields, identities, native types/options/ranges, prerequisites and every planned operation. Unknown, ambiguous, unowned or assigned state blocks execution. `-Keys` can select exact logical keys; pass the same selection to preview, receipt recording and apply. Gated definitions remain excluded. Store-package discovery rejects duplicate unowned package identities.

Only after the exact current preview is approved:

```powershell
$previewHash = (Get-FileHash -LiteralPath ./private/endpoint/intune/policy-preview.json -Algorithm SHA256).Hash.ToLowerInvariant()
& ./endpoint/intune/Policies.ps1 -RecordApproval -OperatorApproved -PreviewSha256 $previewHash
& ./endpoint/intune/Policies.ps1 -Apply -OperatorApproved
& ./endpoint/intune/Policies.ps1 -Apply -OperatorApproved
& ./endpoint/intune/Policies.ps1 -CloseApproval -OperatorApproved
```

The separate receipt binds target/subscription, exact manifest, generated native payloads, implementation hashes, selected keys and original preview bytes. It expires after one hour and requires a preview no older than fifteen minutes. Every mutation rechecks authority and current ownership/assignment state under the shared target lock. Source edits invalidate the receipt; close/revoke it, regenerate and review the preview, then record new authority. Never reuse the branding receipt. The second apply must produce complete owned-field/empty-assignment readback with zero mutations before closure can claim consumed completion. Closure can always revoke incomplete work without calling it complete and repeats unchanged.

The private policy journal tracks only target/subscription, logical keys, stages and service identities, independently of mutable policy values. New approved definitions can reuse those identities; absent, ambiguous or uncertain creates cannot be replayed. `ReadbackRequired` and fully converged `UpdatePending` can recover by readback without repeating a mutation. Nonconverged updates remain blocked.

An explicitly requested `-ReconcileRejectedCreate -OperatorApproved -Keys <exact-key>` can reconcile one local pending intent only when the original native HTTP400 response remains in the same process, its request body exactly matches the original closed receipt/preview and time window, and complete current discovery proves no matching object. It retains minimized private rejection evidence before changing the journal and performs no tenant mutation. No original response, a different payload, a timeout/unknown result or an existing match remains blocked. Do not clear checkpoints manually, delete owned tenant objects, or repeat rejected requests to diagnose them.

Native readback handles parent-expanded compliance actions, catalog keyed settings/groups, concrete MAM collection types and allowlisted integer/Boolean LAPS/Hello values. It does not retrieve LAPS passwords, BitLocker keys or arbitrary encrypted values. Beta APIs and current vendor catalog metadata remain explicit dependencies; a clean tenant must pass its own bootstrap, staging/repeat-apply and device acceptance checks.

## Outcome And Scope

Create a repeatable, supportable LeafIT endpoint configuration with visible house branding and a Microsoft-aligned security baseline. "All policies" means the reviewed set of controls required for selected device scenarios, not every Intune setting, every baseline, or identical policies on incompatible platforms.

The approved implementation scope covers **corporate Windows 11, Windows 365 Cloud PCs, AVD multi-session, Windows 365 Link, corporate macOS, corporate iOS/iPadOS, corporate Android Enterprise, and app-protection-only BYOD on personal iOS/Android**. Delivery is phased and each platform has its own applicability and acceptance gates. Discovery must establish actual editions, builds, enrollment, licenses, existing policies/GPO, security ownership, and assignments before final settings or pilot membership are approved. A denied read is unknown state, not an empty tenant.

| Endpoint | Proposed Treatment |
| --- | --- |
| Corporate Windows 11 single-session devices | First rollout; Entra-joined by preference for new devices. Existing hybrid join/GPO/co-management is assessed, not automatically replaced. Pro/Enterprise/Education applicability is evaluated per setting. |
| Windows 365 user Cloud PCs | Reuse supported single-session configuration where appropriate, with Cloud PC-specific groups/filters and exceptions for provider-managed storage, networking, hardware, and provisioning. |
| AVD multi-session | Separate multi-session branch. Supported device settings target devices; supported user-scope catalog settings target users. Apps install in system context and target devices with Required/Uninstall intent, not Available. Use supported catalog quality-update settings, not normal Windows update-ring profiles. Nerdio remains the owner of objects delegated to it. |
| Windows 365 Link | Separate Windows CPC appliance branch, with its native enrollment and documented CSP subset. Exclude it from local apps, the Win32 brand package, scripts/remediations and Autopilot/ESP. Use only supported Device Health compliance and separately reviewed Defender onboarding. |
| Corporate macOS | Native macOS enrollment/configuration, compliance, supported Defender/app policies and separately packaged artwork. Do not reuse Windows CSPs, BitLocker, Windows LAPS or Windows update rings. Platform image/login behavior must be supported and tested. |
| Corporate iOS/iPadOS | Native supervised/corporate enrollment where selected, platform compliance/restrictions, approved apps and supported managed wallpaper. Apple enrollment and app-purchase certificates/tokens are explicit per-target bootstrap. |
| Corporate Android Enterprise | Separate supported corporate enrollment modes, compliance/configuration, managed apps and applicable wallpaper; Managed Google Play binding and mode choice are explicit prerequisites. |
| Personal iOS/Android | App protection and app configuration only, with no device enrollment, corporate wallpaper/lock-screen enforcement, device-wide security settings or personal-data management. |
| Domain controllers, Azure Local hosts, Windows Server, management appliances, Linux and personal desktops | Excluded from this approved endpoint scope. AVD Hybrid/Azure Local infrastructure and any additional personal-device model require their own selected management/support design. |

Windows 10 is not a new default deployment target; any retained devices need an explicitly reviewed supported servicing/ESU plan. Worldwide operations do not justify forcing one time zone, language, region, keyboard, or licensing usage location on every device/user.

## Ownership And Safety

Microsoft Graph PowerShell will own supported Intune objects. Reuse the existing [identity/Target.ps1](../../identity/Target.ps1) target/private-input guards and [brand definition](../../branding/brand.json). Prefer stable Graph APIs; document any necessary beta API, tested schema/template version, and readback limits per feature. A tested Microsoft365DSC resource will be considered before substantial custom reconciliation, but no DSC runner or generic cross-service policy engine is proposed by default.

Bicep continues to own Azure resources, including existing shared DNS. Intune policies are not Azure resources and will not be wrapped in artificial resource groups or an ARM deployment script just to call them Bicep. The preferred brand package below needs no new Azure hosting. Any later Azure service must have an approved purpose, CAF name, lifecycle, region, and private cost review before implementation.

Discover current policies, baselines, GPO, Defender management, assignments, and vendor ownership first. Review adoption of existing settings; never blindly import a tenant export, delete or rename unmanaged policies, or reconcile Nerdio-owned infrastructure independently. One setting has one configuration owner. Do not enable competing Intune baselines, endpoint-security profiles, Settings Catalog entries, and GPO for the same setting.

The earlier identity migration roster is **not** an automatic Intune assignment group. Review user/device membership separately. Preserve emergency access and service/resource identities. Excluding an admin user does not exempt that person's device from a device-targeted policy: use explicit reviewed device targeting and a separately managed recovery path. This proposal does not change Conditional Access or weaken any existing security control.

## Naming And Targeting

Microsoft recommends descriptive, purpose-oriented policy names, but does not mandate one universal Intune naming string. Use this documented LeafIT convention for tenant objects; CAF remains the naming authority for actual Azure resources, not a fabricated rule for every Intune profile.

| Object | Convention / Example |
| --- | --- |
| Policy | `LeafIT-<Platform>-<Type>-<Purpose>-<Variant>`; examples: `LeafIT-WIN-CFG-Personalization-Corporate`, `LeafIT-WIN-SEC-Antivirus-Corporate`, `LeafIT-WIN-COMP-DeviceHealth-Corporate`. |
| Enrollment / updates | `LeafIT-WIN-ENR-Enrollment-Corporate`; `LeafIT-WIN-UPD-Quality-Pilot` and `LeafIT-WIN-UPD-Quality-Broad` where the actual settings differ. |
| Assignment group | `LeafIT-GRP-INTUNE-WIN-<Workload>-<Ring>`; for example `LeafIT-GRP-INTUNE-WIN-Physical-Pilot`. Use security groups, not licensing cohorts as a shortcut. |
| Filter / application | `LeafIT-FLT-INTUNE-WIN-<Applicability>` and `LeafIT-WIN-APP-BrandAssets-Corporate`; record package version/hash in metadata and detection, not in a constantly renamed display name. |
| Logical reference | Stable source keys such as `windows.branding.corporate` and `windows.physical.pilot`; resolve new target IDs privately. Duplicate or ambiguous managed matches fail closed. |

Use platform codes only for implemented branches: `WIN`, `AVDMS`, and `LINK` are distinct proposed targets; `CFG`, `SEC`, `COMP`, `UPD`, `ENR`, and `APP` distinguish object purpose. Document scope, setting owner, applicability, assignments, rollback, and source key in each managed object's description. Keep names stable; revisions and template versions live in Git/metadata. Do not add a redundant environment token, tenant ID, personal name, geographical location, or date merely for decoration.

Normal configuration/security policies move from pilot to broad by changing reviewed assignments, not by cloning identical policies per ring. Separate policies are justified by different settings or applicability. Update rings intentionally have different deferrals/deadlines. Define any Autopilot/device-computer-name template separately against platform limits and collision rules; do not rename existing devices or impose Azure resource naming on vendor-generated guest names.

Use device groups for device-scoped configuration, user groups for user-scoped settings, and supported assignment filters for edition/build/ownership/workload applicability. Company Portal customization targets user groups, not device groups. Do not mix user/device inclusions and exclusions assuming they cancel each other. No first deployment uses All users or All devices. Start with explicit, small, reviewed pilot membership; RBAC scope tags are administrative scope, not device assignment filters.

The approved corporate branding choice is **enforced wallpaper and lock screen where the exact platform/edition supports it**. This is not approval to bypass SKU restrictions, configure unsupported appliance settings, or target personal devices. The naming convention, one-setting/one-owner design, local Windows brand package and pilot-first assignment model are approved; actual membership and setting payloads require their own exact current-target approval. Additional approved platform codes are `MAC`, `IOS` and `ANDROID`; `MAM` identifies app-protection-only policy purpose, not device enrollment.

## Policy Catalog And Gates

The table below retains the overall intent and acceptance gates. The implemented subset and exact native identifiers/values are in [policies.json](policies.json); it is not a claim that every enrollment mode, connector, app or device behavior is implemented or accepted. No unsupported setting or broad security exception is silently substituted.

| Area | Proposed Policy / Behavior | Main Gate |
| --- | --- | --- |
| Enrollment | Reviewed MDM user scope, platform restrictions, corporate ownership and enrollment limits; standard-user enrollment. Autopilot profile/ESP only for selected physical-device scenarios. | Do not change tenant-wide enrollment defaults or block existing personal devices until inventory and impact are approved. Cloud PCs and Link retain their supported provisioning flows. |
| Compliance | Require a supported OS, healthy Defender/firewall/antivirus and appropriate encryption/boot health where applicable; notification/grace before blocking. | Establish reporting first. TPM, Secure Boot, BitLocker and risk checks differ by workload. Compliance is not Conditional Access; no access enforcement is enabled here by implication. |
| Defender antivirus | Cloud-delivered protection, real-time protection, current signatures and supported PUA protection; preserve compatible existing security ownership. | Confirm active AV provider, Defender license/integration, exclusions and tamper-protection owner. No blanket security bypass or unnecessary scan tuning. |
| Defender onboarding / EDR | Review the target's Intune-Defender connector and deploy only the supported, newly resolved target onboarding policy for eligible devices. Prove sensor/service health separately from antivirus settings. | Defender for Business includes EDR for its eligible population; Defender for Endpoint Plan 1 is not full Plan 2 EDR. Do not replay old-tenant onboarding content, assume mixed licenses change the service experience, or turn on unsupported Link/VDI settings. |
| Firewall | Enable applicable Windows firewall profiles; inbound protection with explicitly reviewed app/administration exceptions. | Prove MDM, Defender, Cloud PC/AVD management and approved remote access are not blocked. No generic allow-any rules. |
| Attack surface reduction | Task-focused ASR policy; start eligible rules in audit and review findings before block. | Pilot line-of-business apps, Office, scripts, remote help and profile/VDI tooling. Controlled Folder Access and Network Protection have their own audit/support gates. |
| Disk encryption | Endpoint-security BitLocker policy on supported physical devices, with recovery escrow verified before enforcement. | Confirm TPM, hardware, OS entitlement, recovery access and existing encryption. Do not impose a physical-PC disk policy on service-managed Cloud PC or virtual-host storage. |
| Local administrator protection | Windows LAPS for supported corporate Windows devices; least-privilege local group membership and audited recovery access. | Confirm directory backup/permissions and local-account management method. Never store/retrieve passwords in public evidence or automatically remove recovery access. |
| Account protection | Supported Windows Hello for Business and credential protections after join/authentication requirements are agreed. | Credential Guard/VBS and security-key/Hello behavior must be supported by the device/VDI scenario. No mandatory PIN/Hello rollout without enrollment and recovery testing. |
| Windows hardening | Use the current Microsoft Windows security baseline as a reviewed reference and pin its tested version. Create a curated profile only for settings not owned elsewhere. | Publish a setting-level ownership/conflict matrix. Do not assign the full Windows, Edge, Defender and Cloud PC baselines on top of dedicated policies blindly. |
| Edge and Microsoft 365 configuration | SmartScreen/phishing protection, modern authentication and approved managed browser/Office behavior; business account defaults where supported. | Review extensions, legacy sites, Office macros and app activation. Do not change the default browser, deploy all extensions, or invent enterprise allowlists. |
| OneDrive | Supported business-account sign-in, Files On-Demand and reviewed sync restrictions. Known Folder Move only for approved persistent-user scenarios. | Verify data location, user consent/migration impact and existing sync. Do not layer Known Folder Move over FSLogix/AVD profile handling without its own design. |
| Windows updates | Separate pilot/broad quality-update rings for supported single-session devices, supported feature release targeting, deadlines, reboot experience, and separately reviewed drivers/firmware. | One update authority: choose native rings or a selected Autopatch workflow, not both. AVD multi-session uses its supported Settings Catalog quality-update subset and reviewed image/host maintenance owner, not ordinary update-ring profiles. |
| Required/available apps | Company Portal and the brand package for eligible single-session Windows devices; reviewed Windows App, Teams and Microsoft 365 Apps where the scenario and licenses require them. | Package only selected apps; use supported Store/Win32/Microsoft 365 app delivery. VDI app optimization and installation context are separate. Desktop Office is not included in every Microsoft 365 plan. |
| Company Portal | LeafIT name, green theme, light/theme logos and supplied brand image, with private approved support/privacy details. | Review default versus user-group customizations and actual Graph/API coverage. Do not overwrite unrelated enrollment/privacy/self-service settings. |
| Desktop / lock screen | LeafIT images deployed locally, then supported personalization settings assigned only to eligible devices. | Edition/build validation, package-before-policy sequencing, offline/logon testing, no guessed download URL or edition bypass. |
| Reporting / maintenance | Read back owned settings and assignments, report applicable devices, errors, conflicts, compliance, app detection and drift. | Do not auto-wipe, retire, reset, force reboot, collect secrets or continuously remediate unmanaged settings. No Remediations dependency without verified entitlement and need. |

Certificate/Wi-Fi/VPN, application-control enforcement, device control/removable-storage blocking, browser certificate deployment, DLP, privileged access products, Autopatch, Remote Help, Cloud PKI, Endpoint Privilege Management and other premium features require their own selected requirement, licensing and bootstrap. They are not silently bundled into a wallpaper/security-baseline change. The approved macOS/corporate-mobile branches will have their native enrollment, compliance, security, app and supported branding definitions; personal mobile receives only the separate MAM/app-configuration branch. Exact enrollment modes, settings, connectors, pilots and assignments remain review gates.

## Brand Delivery

Reuse the approved [house guide](../../branding/README.md), [palette](../../branding/brand.json), [Company Portal exports](../../branding/exports/intune/logo-theme.png), and [Windows wallpaper](../../branding/exports/windows/wallpaper.png). Brand sources remain under `branding/`; Intune owns delivery and assignments, not a second logo generator.

| Surface | Proposed Delivery |
| --- | --- |
| Company Portal | Native Intune customization: LeafIT, green `#166534`, light/theme logo pair and 1600x900 brand image. Actual support/website/privacy inputs remain private and must exist before publication. |
| Windows desktop | Required Win32 brand-assets application in system context copies reviewed artwork to `C:\ProgramData\LeafIT\Branding\`, with standard users read-only and only authorized system/admin processes able to modify it. Settings Catalog or the supported Personalization CSP references the local image file. |
| Windows lock screen | A separately framed 16:9/4K derivative generated from the existing brand source, leaving clock/status/credential areas legible. Apply only through supported OS policy; do not disable Spotlight, user choice or other behavior beyond the reviewed owned setting set. |
| Teams / Office collateral | Existing meeting backgrounds and document artwork remain reusable collateral. Organization-wide Teams backgrounds and Office template delivery have their own supported service/packaging and entitlement review; do not fake a Teams policy by overwriting per-user caches. |
| Link / boot-to-cloud sign-in | Use only native appliance/boot-to-cloud CSP settings proven for that exact product/mode. The Win32/local-application delivery path is excluded from Link. A CSP appearing on Link's supported list does not mean every setting has an effect. CompanyName/CompanyLogoUrl are not general Windows sign-in branding. |

Prefer a self-contained Intune-delivered package over an unauthenticated Azure blob, expiring SAS, public repository URL, or live tenant-specific web endpoint. There is no new storage account, CDN, public container, or recurring hosting charge in this proposal. If a required platform cannot consume the local package, document the supported alternative and obtain approval before changing delivery.

The first package implements install/detect/uninstall behavior, pinned content hashes, version `1.0.0`, protected directory/file permissions, safe paths and removal limited to its owned files. It does not edit users' wallpaper settings/caches, delete personal backgrounds, scrape credentials, deploy secrets or install the font. [branding/Build.ps1](branding/Build.ps1) stages exactly the native-PowerShell wrapper, standalone script and desktop image, then builds `.intunewin` with Microsoft's checksum-pinned, signature-verified Content Prep Tool. Generated packages/tooling/evidence remain ignored rather than being committed.

The reviewed [lock-screen artwork](../../branding/exports/windows/lock-screen.png) has an isolated local [version 1.1.0 draft](branding/drafts/1.1.0/desired.json). It is not the active definition. `Deploy.ps1 -Draft` can preview it using GET only; draft approval/apply remain explicitly blocked. See the draft workflow below before any promotion.

Personalization CSP explicitly accepts local file URLs, but its overall guidance restricts ordinary personalization to Windows Enterprise/Education, with specified Pro shared-PC/education exceptions. Do not enable education or boot-to-cloud modes just to bypass licensing/SKU restrictions. Validate the exact edition/build and supported setting before targeting; a table listing Pro alone is not proof the normal Pro scenario qualifies. Personalization policies can prevent users changing images, so that effect needs explicit approval. Do not promise immediate device policy ordering: first prove the brand package installed on the pilot, then assign the image policy; check content hashes plus `DesktopImageStatus`/`LockScreenImageStatus` and the actual UI.

## Automation And Proposed Files

Local automation and read-only discovery are now authorized for the approved scope. The following layout is the implementation contract; only files needed for an implemented step will be added. A planned file or policy below is not proof of a deployed service, and tenant writes remain separately gated:

```text
endpoint/
  intune/
    README.md                 This proposal, decisions and acceptance gates
    permissions.json          Reviewed delegated read-only/implementation scope sets
    Initialize-Session.ps1    Explicit permission sign-in and target/scope verification
    Discover.ps1              Implemented GET-only metadata discovery and offline checks
    desired.json              Implemented unassigned desktop-branding draft and pinned asset
    Deploy.ps1                Default GET-only preview; approved v1 apply; local-only migration checks
    Executor.ps1              Exact approval/freshness/provenance checks and exclusive target lock
    Native.ps1                Native writer library; offline fake-transport checks, no CLI apply
    Migration.ps1             Guarded changed-artifact migration library and fake-transport checks
    Test.ps1                  Implemented offline draft/payload/asset validation; no tenant access
    branding/
      BrandAssets.ps1         Standalone Windows PowerShell 5.1 Install/Detect/Uninstall modes
      BrandAssets.cmd         Native PowerShell wrapper; no Intune environment expansion needed
      Build.ps1               Guarded three-file staging and pinned local .intunewin build
      drafts/1.1.0/
        desired.json          Local two-image package/policy draft; tenant apply disallowed
        BrandAssets.ps1       Standalone immutable v1.1.0 runtime; strict v1.0.0 migration
```

Keep native API operations feature-scoped; split a deployer only if contracts materially differ. Do not add a generic reconciliation framework, an always-on runner, separate state infrastructure or new CI credentials for this phase. Use Graph Bicep only for suitable supported directory objects where it actually reduces code, not as a claim that ARM what-if covers Intune. Group lifecycle and identity ownership must remain explicit.

| Stage | Required Behavior |
| --- | --- |
| Discover | Explicit configured target, existing context only, pagination, minimized private inventory, effective API permission/RBAC check and assignment/conflict report. Never sign in, grant consent, change MDM authority or enroll a device as an implicit side effect. |
| Define / validate | Reviewed owned settings and applicability, stable logical keys, exact supported schema/template references and source asset hashes. Resolve group/filter/app/policy IDs from the current target, not old export IDs or tenant domains in public source. |
| Preview | Default mode, no writes: show field/assignment changes, conflicts, unsupported settings, prerequisites and planned app content. Reject ambiguity; do not silently create duplicates, overwrite unmanaged objects or weaken controls to pass validation. |
| Apply | Explicit approval and `-Apply`; separate object creation from initial assignment. Create dependency groups/filters/apps before dependent policies; assign only the reviewed pilot; preserve unowned properties and existing baseline until a deliberate migration plan is approved. |
| Verify / repeat | Read back owned properties and exact include/exclude/filter/scope-tag assignments; inspect device-side policy/app/compliance status. Repeat apply must report NoChange rather than create another object or re-upload unchanged content. Handle pending Intune delivery and throttling explicitly, not with infinite retries. |

Reuse current installed Microsoft Graph tooling, with operation-specific least-privilege permissions. Intune configuration, apps, service/enrollment settings and device-report reads require different permission families; no grant-all scope list or managed-device write/wipe permission is assumed. Use scoped native Intune roles for operators. Do not assume Intune scope tags restrict a broadly consented Graph application; review application authorization separately.

Keep actual tenant/subscription IDs, target contact addresses, group memberships, privacy URLs and any private commercial inputs in ignored `.env` or appropriately minimized ignored evidence. Runtime mappings, discovered exports, previews, package artifacts, deployment status and device evidence belong under ignored `private/endpoint/intune/`. Sanitize desired definitions before publishing. An ignore rule does not make a tracked file private.

### Implemented Read-Only Preflight

[Discover.ps1](Discover.ps1) is the implemented read-only first step. [desired.json](desired.json) retains the original desktop-branding definition and app contract; the isolated branding migration and broader [policies.json](policies.json) catalog have separate inputs and journals. [Test.ps1](Test.ps1) validates those definitions: `-Package` runs isolated artwork lifecycle/refusal checks, `-Writer` tests the native protocol, `-Executor` tests branding approval/freshness/lock guards, and `-Policies` tests the separate policy batch. Local artwork delivery, package building, GET-only previews and guarded unassigned writers are implemented. Local checks do not authorize live writes; actual deployment evidence remains private. Assignments, bootstrap and device acceptance remain separate gates.

```powershell
& ./endpoint/intune/Discover.ps1 -CheckOnly
& ./endpoint/intune/Discover.ps1
& ./endpoint/intune/Discover.ps1 -IncludePolicyDetails -CheckOnly
& ./endpoint/intune/Discover.ps1 -IncludePolicyDetails
```

`-CheckOnly` validates synthetic target guards, the read-only surface catalog, required server-side field selection, metadata minimization and denied-versus-empty results without loading private inputs or contacting the tenant. The live command requires an existing target-authenticated Azure/Graph path verified by the shared helper; it follows pagination and uses only GET for tenant data. It stores minimized current-target results under ignored `private/endpoint/intune/discovery.json`. Console output contains capability/status information, not identifiers, device names, contacts or license counts.

The default reads metadata for 14 surfaces: policy families, apps/MAM, enrollment, filters, Company Portal, devices, Apple enrollment expiry, groups and enabled service-plan definitions. `-IncludePolicyDetails` extends this to 24 surfaces with administrative templates, Windows/macOS script and remediation metadata, update profiles, app configuration and Autopilot profiles. It also reads mapped settings and assignment relationships into ignored `private/endpoint/intune/policy-review.json`. General setting values are retained as change-sensitive fingerprints; selected safe enrollment and Company Portal fields are retained for scope/default review. Executable app/script content is not downloaded. Offline checks cover fingerprint stability and empty/single-item relationship arrays.

Neither mode establishes semantic conflict freedom, verifies every connector or external GPO/vendor control, validates per-user licensing/device applicability, approves pilot membership, or declares a clean tenant ready. A fingerprint can detect change but cannot explain a setting's meaning. Readable settings/assignments are not proof of supported device behavior. The review does not read recovery secrets, device serials, personal email/UPN fields or Apple token contents. Beta discovery surfaces are explicit in source and require current schema validation before a selected writer is used.

Denied, unsupported, throttled or otherwise failed reads retain a null item count and unknown state; a completed empty collection is different. Directory/group access and an enabled Intune plan do not prove Intune API authorization, RBAC, user licensing, MDM authority or device enrollment. Do not create a second baseline merely because the original configuration cannot be read.

For the selected metadata queries, review these delegated read-only permission families and their current endpoint requirements before an authorized operator changes consent:

| Read Family | Scope To Review |
| --- | --- |
| Configuration, compliance, endpoint-security metadata and filters | `DeviceManagementConfiguration.Read.All` |
| Applications and mobile app protection | `DeviceManagementApps.Read.All` |
| Enrollment, service configuration and Company Portal metadata | `DeviceManagementServiceConfig.Read.All` |
| Windows/macOS management, health and remediation script metadata | `DeviceManagementScripts.Read.All` |
| Managed-device readiness metadata | `DeviceManagementManagedDevices.Read.All` |

Group and licensing metadata also require their appropriate existing directory/organization read permissions. The operator must separately verify the supported Intune read role/RBAC scope, tenant license requirements and any endpoint-specific authorization. An authenticated Azure/Graph directory session is not a substitute. Permission sign-in is an explicit bootstrap action, not part of running discovery. `Discover.ps1` never requests new scopes, grants consent, assigns roles or changes licenses. Re-run it after the separately reviewed authentication/consent bootstrap, then review actual settings/assignments and candidate pilots before using a selected writer.

### Read-Only App And Policy Preview

```powershell
& ./endpoint/intune/Deploy.ps1 -CheckOnly
& ./endpoint/intune/Deploy.ps1
& ./endpoint/intune/Deploy.ps1 -Draft -CheckOnly
& ./endpoint/intune/Deploy.ps1 -Draft
```

`-CheckOnly` runs synthetic target, ownership, ambiguity, assigned/unknown-state and native app-schema checks without private inputs or tenant access. The default command verifies existing target authentication, the current definition hash, all three staged/source hashes and the built artifact hash. It does not rebuild/download content or sign in interactively. Stale inputs fail closed and require an explicit local rebuild.

Live reads use only Graph v1.0 GET for app/configuration collections and matching owned details/assignments, with shared target verification and pagination. Match by exact logical source marker or case-insensitive name; duplicate matches, unowned name collisions, unread state, wrong types and existing assignments block the object proposal. Compare the specified owned JSON fields structurally, not by dictionary order. `NoOwnedFieldChanges` is only a field comparison, not proof of uploaded app content, publication, device delivery or semantic freedom from external policies.

The native Win32 proposal uses `win32LobAppPowerShellScriptRule` in `rules`, not the older beta detection-resource shape. Its draft requirements are x64 and `Windows11_24H2` minimum; these are proposed restrictions, not evidence of actual edition, ownership, join/enrollment or single-session eligibility. The detection rule currently proposes `enforceSignatureCheck=false`; explicit unsigned-script approval or a separately reviewed signing/trust path is still required before app creation.

Payloads, matched runtime IDs, owned-field differences, artifact provenance and write gates are saved only under ignored `private/endpoint/intune/deployment-preview.json`. Console output contains logical keys and status, not target IDs, contacts, script content or package encryption metadata. The preview deliberately never reads/decrypts content-prep encryption metadata or requests upload credentials.

The explicit `-Draft` selector instead loads the isolated v1.1.0 definition and four-input package evidence, verifies its source/staged/artifact hashes, and stores only ignored `private/endpoint/intune/draft-1.1.0-preview.json`. Its mode is `ReadOnlyDraftPreview`, with `DraftOnly=true`, `ApplyImplemented=false`, `TenantApplyAllowed=false` and `ReadyForApply=false`; the active unassigned executor does not accept that snapshot mode. `-Draft -Apply`, `-Draft -RecordApproval` and `-Draft -ResumePublication` are rejected before private-input loading or authentication. No active definition, v1 journal, receipt or preview is overwritten.

The draft preview compares existing unassigned objects with the proposed app detection/description and two-setting personalization payload. A current profile containing only `DesktopImageUrl` remains a one-setting current-state projection: the absent lock-screen setting is proposed drift, not invented readback. Changed-artifact content/journal migration and its guarded executor handoff are implemented and fake-transport tested as a separate library; live CLI integration, authorization and acceptance remain gates. A metadata update proposal is not proof that the draft's package is uploaded, published or deployable.

Without switches, `Deploy.ps1` remains GET-only. A separate `-Apply` mode can call the native writer only after the explicit private object-write receipt and all runtime guards pass; it is never entered by preview or offline checks. Local implementation does not grant this approval. A `CreateUnassigned` or `UpdateOwnedUnassigned` proposal is not authorization, and read-only previews deliberately retain `ReadyForApply=false`. Assignments, role/consent changes, global enrollment defaults and default Company Portal changes are outside the executor. Actual assignments and endpoint acceptance remain deferred when devices are unavailable.

### Guarded Unassigned Executor

```powershell
& ./endpoint/intune/Test.ps1 -Writer -Executor
& ./endpoint/intune/Executor.ps1 -CheckOnly
```

These commands use synthetic approvals, fake transports and unique temporary lock/journal fixtures only. They never invoke `-Apply`, authenticate or contact a tenant. Tests cover missing/local-only approval, target/package/preview mismatch, stale preview, explicit-zone expiry, nonboolean approval, payload/live-state drift, lock contention, release after failure and narrowly verified journal-progress resume.

The separately requested live entry point is `Deploy.ps1 -Apply`; do not run it as part of preparation/testing. It validates the private design review and separate write receipt before opening a target Graph session. The exact receipt lives at `writeGateReview.objectWriteApproval` inside ignored `private/endpoint/intune/readiness.json` and is not created or granted by the executor.

After explicit operator approval, `Deploy.ps1 -RecordApproval` records only the local one-hour receipt for the current target, package and raw preview hash; it performs no tenant writes and grants no assignments. It must not be used to manufacture approval from a request to preview or test. Re-recording after a recoverable stop requires confirming unchanged approved payloads and checkpointed object identities, not broadening the operation.

| Required Receipt / Guard | Contract |
| --- | --- |
| Explicit authorization | Existing design/unsigned-detection review must match the current definition/artifact. `writeGateReview.freshObjectWriteApprovalGranted`, `tenantPolicyOrApplicationWritesAuthorized`, `readyForApply`, root `authorizedWork.tenantPolicyOrApplicationWrites`, and receipt `Granted` must be actual JSON `true` booleans after separate operator approval. Do not flip them merely to test code. |
| Exact scope / identity | Receipt `Scope` is `UnassignedAppAndPolicy`; `TenantId`, `SubscriptionId`, `DefinitionSha256`, `ArtifactSha256` and `PreviewSha256` must match the configured target, current verified package and exact saved preview bytes. Native app/policy payloads and intended empty assignments must match the source specifications. |
| Time | `ExpiresUtc` must include a time zone, be unexpired and no more than four hours ahead. The approved preview must include private `TargetBinding` and be at most fifteen minutes old; older snapshots require fresh preview/review. Timestamp strings are preserved during JSON parsing. |
| Exclusive operation | A private tenant-keyed `.lock` file is opened with no sharing and held across provenance revalidation, fresh GET-only comparison, journal recovery, native object/content operations and readback. The lock file is not deleted on release. This serializes processes using this active repository, not independent clones/machines. |
| Revocation / changed state | Approval and the exact saved preview are checked again before each mutation/upload. Changed inputs, external drift, unknown/assigned state or altered identity stop execution. Known earlier progress may resume only when the same target-bound journal proves the object ID and its desired fields already match exactly. |

The executor recomputes current definition, source/staged-content and artifact provenance under the lock and uses a fresh in-memory GET-only snapshot without overwriting the approved preview. Native collection reads use the shared pagination helper; unknown assignment pagination remains blocked. Only the two reviewed logical objects are handled. Native app/policy calls preserve the tested pending/uncertain-write journal behavior; encrypted content keys and upload credentials remain transient and out of console output/state.

Successful local tests do not establish actual Intune server acceptance, effective write RBAC, publication, a no-change live apply or device readiness. Keep write authorization false until a separate exact-object decision. Do not delete checkpoints to bypass uncertain outcomes, reuse receipts for changed content, or assume a successful unassigned apply authorizes assignments. Global defaults, unmanaged objects and device actions remain protected.

### Native Writer: Local Verification Only

[Native.ps1](Native.ps1) implements feature-scoped native object and content operations as a library. Running it without `-CheckOnly` only defines functions; it does not authenticate, load private target inputs, open a tenant session or write anything. There is no standalone apply command. Do not manually invoke its network-capable functions as a substitute for an approved executor.

```powershell
& ./endpoint/intune/Test.ps1 -Writer
& ./endpoint/intune/Native.ps1 -CheckOnly
& ./endpoint/intune/Native.ps1 -CheckOnly -PackagePath ./private/endpoint/intune/brand-package/1.0.0/output/BrandAssets.intunewin
```

The first two commands use synthetic objects, memory streams and a unique temporary checkpoint fixture; no tenant inputs, authentication or network are used. The optional package path additionally verifies that local archive in memory, including bounded/DTD-disabled metadata parsing and the pinned `ProfileVersion1`/SHA-256 shape. It does not print encryption values, decrypt the payload, upload it or claim service acceptance. Encryption metadata stays transient; journals admit only reviewed phases, IDs and integrity fingerprints.

| Native Behavior | Locally Verified Boundary |
| --- | --- |
| Object create/update/readback | Explicit app/policy collections, logical ownership, unique identity and empty known assignments. Save a pending checkpoint before each write; repeat converged calls report NoChange. Unknown outcomes, missing tracked objects and ambiguous/unowned/assigned state block automatic replay. |
| Encrypted upload | Read only the encrypted archive entry; stream 4 MiB blocks with stable IDs and an XML block list. HTTPS public-Azure blob URLs and expiry are checked. The storage adapter sends no Graph credentials/cookies, follows no redirects and returns no signed URLs in errors. |
| Commit and publication | Create one content version/file, upload encrypted bytes, commit transient encryption info, require successful file readback, then patch only the app's committed content version. Pending responses return explicit progress without sleeps, infinite polling, reupload or blind commit/publication replay. Published readback plus a matching journal is required for NoChange. |
| Checkpoint recovery | Atomic flushed file replacement; bind to target, definition and artifact hashes, reject unreviewed/sensitive fields and redirected paths. Production journal path is ignored/untracked `private/endpoint/intune/native-state.json`; local checks use only a unique current-temp fixture. |
| Failure/refusal checks | Fake transports verify no duplicate creates/uploads, owned-field repair, uncertain-write stops, pending storage/commit/publication, assigned-app and changed-artifact refusal, unsafe destination/route rejection and secret-free journals/errors. No successful live network request is exercised. |

The existing shared Graph helper remains the transport owner. Native adapters limit Graph routes to the reviewed app/policy/content APIs and require matching Azure/Graph targeting. The executor supplies complete native collection reads through that helper; unresolved assignment pagination remains blocked rather than treated as complete. Actual service/schema/authentication acceptance and repeated NoChange must be verified privately on each target, not inferred from local fake transports.

Native content routes explicitly include `/microsoft.graph.win32LobApp/contentVersions`; do not use the untyped mobile-app content route as though the live service necessarily resolves the subtype. Native PATCH bodies include their concrete `@odata.type`, including the minimal publication patch that owns only `committedContentVersion` beyond that type annotation.

Compare only specified owned nested fields, preserving array length/order and exact values; Graph-added unowned detection-rule defaults are not configuration drift. Ordinary v1.0 readback can mask owned image values. Verification uses beta only to obtain encrypted-reference metadata, then the documented v1.0 `getOmaSettingPlainTextValue` GET. This path is restricted to the exact owned profile and one or both allowlisted `DesktopImageUrl`/`LockScreenImageUrl` nodes with their exact reviewed local image URLs. Missing proposed settings remain missing; duplicates or unexpected nodes are rejected before plaintext requests. Any unexpected returned text is rejected and omitted from logs; do not generalize this helper to passwords, Wi-Fi/VPN secrets or other settings.

A pending update may be reconciled without another PATCH only when current identity, empty assignments and all owned fields prove convergence. An uncertain content-version create may recover only the unique empty uncommitted version under the owned unassigned app; nonempty/multiple/committed candidates remain blocked. For a definitively rejected publication whose readback proves the file committed but the app inactive, guarded `Deploy.ps1 -Apply -ResumePublication` explicitly retries only the corrected activation PATCH. It does not recreate, reupload or recommit content; never use it to override unknown or processing publication state.

Successful apply/readback summaries are stored under ignored `private/endpoint/intune/native-verification.json`, with target/package bindings, logical actions and request counts but no encryption metadata. Require complete readback and a repeated NoChange with zero mutations/uploads, then close the consumed operation's private receipt. Live acceptance and recovery evidence are per target; keep them out of public desired state. Assignments and real-device behavior remain independent acceptance gates.

The guarded executor now checks the exact private design decision and fresh preview, requires separate object-write approval, verifies package provenance/targeting and holds the repository's exclusive target lock for the whole operation. Atomic checkpoint replacement alone is not a lock. Recovery from an uncertain create, failed/expired upload, changed artifact/version or external drift still needs explicit readback/review; do not delete the journal and blindly retry. Expired approval/preview also requires renewed review. Pending URI expiry/renewal and large/sovereign-cloud scenarios are not silently supported.

These local tests are not proof of successful tenant writes, native server acceptance, licensing/RBAC, assigned-device delivery or a clean-tenant rebuild. `ReadyForApply` stays false until separate exact-object authorization and prerequisites are satisfied. Global defaults, unrelated objects and assignments remain outside this writer's managed surface.

### Ownership Review Before Any Write Preview

Each discovered object starts as `UnadoptedDoNotModify`. Record current-target findings and unresolved coverage under ignored `private/endpoint/intune/readiness.json`, alongside the source discovery evidence. Keep inventory counts, IDs, actual settings, assignments and operational decisions out of public desired state. Empty collections only establish absence within that successfully read API family and operator visibility, not an absence of GPO, Defender, provisioning, vendor or device-local controls.

| Area | Ownership Decision And Preview Boundary |
| --- | --- |
| Enrollment defaults and Hello/ESP | Preserve existing global defaults and their priority/assignments. Resolve every default's concrete type before adoption; an unclassified profile or fingerprints alone cannot justify overwriting it. New scoped enrollment behavior needs a precedence and impact review. MAM-only BYOD does not authorize silently blocking personal enrollment tenant-wide. |
| Company Portal and endpoint artwork | Preserve the default Company Portal fallback; zero explicit assignments does not make a default harmless or unassigned. Preview a supported nondefault customization against a reviewed user pilot first. The existing brand source owns artwork; an eligible Windows app owns local files, and the personalization profile owns only the approved image settings. |
| Configuration, compliance and security | Give each exact setting one native Intune policy owner after checking GPO, Defender and other management sources. Dedicated endpoint-security policies and a curated baseline must not configure the same setting twice. Conditional Access, recovery-secret access and device actions are outside this consent/bootstrap phase. |
| Applications, scripts and updates | Native Intune owns only reviewed objects and assignments. Keep executable content review separate from metadata reads. Resolve update/image ownership with Cloud PC, AVD and Nerdio workflows; do not independently reconcile vendor-owned objects or assign normal update rings to multi-session hosts. |
| Corporate mobile/macOS and personal MAM | Use separate supported native platform definitions and connector prerequisites. Personal mobile remains MAM/app-configuration only; Link stays outside app/script/Autopilot delivery. Existing groups, enabled service plans and an empty device inventory do not supply approved pilot membership, licensing or device acceptance evidence. |

The private review must distinguish completed API/detail reads from semantic ownership/conflict review and device acceptance. Local definition/package authoring and unassigned previews do not require a pilot device. Before an approved unassigned tenant write, resolve the exact payload/schema, ownership, relevant service prerequisites and fresh object-write preview. Actual device applicability, enrollment, per-user entitlement, pilot/recovery membership and device acceptance remain gates for assignment and rollout, not blockers to local preparation. A fresh review is required when the target, schema, assignments or management owner changes.

### Permission Bootstrap For Later Implementation

[permissions.json](permissions.json) is the portable definition. [Initialize-Session.ps1](Initialize-Session.ps1) defaults to preview and supports separate `ReadOnly` and `Implementation` permission sets. The implementation-capability consent request is approved as a separate operator sign-in; that approval does **not** authorize policy/application creation, group changes, assignments, enrollment/connector changes or device actions.

| Implementation Capability | Delegated Scope Requested |
| --- | --- |
| Configuration, compliance and applicable endpoint-security policy definitions/assignments | `DeviceManagementConfiguration.ReadWrite.All` |
| App packages, MAM/app configuration, assignments and the documented Company Portal branding-profile update | `DeviceManagementApps.ReadWrite.All` |
| Enrollment/service configuration and the documented Company Portal branding-profile create | `DeviceManagementServiceConfig.ReadWrite.All` |
| Approved Windows/macOS management and health/remediation script resources | `DeviceManagementScripts.ReadWrite.All` |
| Device inventory/readiness only | `DeviceManagementManagedDevices.Read.All` |
| Later explicitly owned Intune assignment groups | `Group.ReadWrite.All` |
| Target organization and license/service-plan prerequisites | `Organization.Read.All` |

Read/write scopes include the corresponding read capability, so the implementation set does not redundantly request both. `ReadOnly` instead requests the five Intune read families plus `Group.Read.All` and `Organization.Read.All`. The specific Company Portal create/update API documentation currently lists different permission families; recheck the selected operation/API version instead of assuming all branding operations use one scope. `DeviceManagementEndpointSecurity.ReadWrite.All` is not additionally requested when the chosen configuration API accepts the already selected configuration permission.

Documented feature-required permission additions are authorized as part of this scope; add each to the versioned permission definition with its purpose and current API reference, validate it, and record requested-versus-observed capability privately. Do not translate this into requesting every Graph permission. Script APIs now require their separate scripts permission family, not merely device-configuration permission. Script write capability can deploy executable code; actual source/content review, appropriate licensing, owned-object checks, target/pilot review and separately approved assignments remain mandatory. Adding this scope neither deploys a script nor licenses Remediations.

The Intune and group write scopes are broad capabilities exercised on behalf of the signed-in user, not object-scoped consent. Managed ownership checks, explicit membership review, native Intune RBAC and fresh write/assignment approval must still constrain each later operation. This initializer neither requests nor uses managed-device writes/privileged actions, Intune RBAC writes, broad directory/user/application/consent-management writes, Conditional Access writes, recovery-key/password retrieval or product-license assignment. It creates no custom application/certificate and programmatically grants no role or admin consent. Microsoft sign-in may require an authorized tenant admin to consent to the reviewed scopes.

Run these from the repository root in the retained target-authenticated PowerShell process:

```powershell
& ./endpoint/intune/Initialize-Session.ps1 -PermissionSet Implementation -CheckOnly
& ./endpoint/intune/Initialize-Session.ps1 -PermissionSet Implementation
```

To request the reviewed implementation capability, complete this command **directly in the terminal** and approve sign-in/consent in Microsoft Edge Beta. Use an authorized target admin, not the migrated pilot persona; never paste a password, device code or token into chat:

```powershell
& ./endpoint/intune/Initialize-Session.ps1 -PermissionSet Implementation -Connect -Interactive
```

The initializer opens the official device-login page explicitly in Edge Beta and uses the installed SDK's tenant-pinned native device flow with a process-scoped context. Run the interactive authentication command directly: do not assign its output to `$null`, capture/filter it, or redirect it into a repository log, because that can hide the native device-code prompt and cause an inactivity timeout. Authentication codes and tokens are not durable environment definitions or evidence. The initializer refuses an unrelated Graph tenant, and replaces a matching but insufficient session only during explicitly requested interactive bootstrap. After sign-in it verifies the delegated tenant, requested token scopes and organization readback, records only minimized session evidence privately, and leaves the verified process session available for discovery. Cached consent, token scopes or a successful sign-in do not by themselves prove effective Intune RBAC or endpoint readiness.

Then run the still-GET-only discovery in that same process:

```powershell
& ./endpoint/intune/Discover.ps1
```

The session receipt in ignored `private/endpoint/intune/session.json` proves only the observed authentication/capability checks. A permission request or prepared command is not a completed consent grant. Actual policy writers and assignments remain separately gated on readable inventory, conflict/applicability review, exact payloads and fresh approval. Do not silently downgrade security, request additional unrelated scopes, grant roles or use broad device-action permissions to make a denied read pass.

## Licensing And Bootstrap Gates

The [root product-licensing section](../../README.md#product-licensing) records the proposed minimum qualifying bundles and separate entitlements, with sources checked 2026-10-15. For eligible commercial knowledge workers within the Business-family limit, the core route is **Microsoft 365 Business Premium (Intune Plan 1, Microsoft Entra ID P1, Microsoft Defender for Business)**, with qualifying Windows licensing assessed separately. It is not a claim that normal Windows Pro supports Enterprise-only Personalization CSP behavior. The Enterprise-family route is **Microsoft 365 E3 (Windows Enterprise E3, Intune Plan 1, Microsoft Entra ID P1, Microsoft Defender for Endpoint Plan 1)**; add **Defender for Endpoint Plan 2** only if its EDR capabilities are selected. Defender for Business already includes EDR for its qualifying population. Do not assume mixing a few Plan 2 licenses changes a Defender for Business tenant to the Plan 2 experience.

Core Intune licensing, actual Windows edition/upgrade rights, Defender integration, Cloud PC/AVD access rights and optional premium products are distinct requirements. Cloud PCs need the applicable separate Windows 365 product entitlement and qualifying Windows/Intune/Entra components; AVD access and eligible OS rights are also separate from managing its hosts in Intune. Verify the exact selected product/user eligibility before choosing a route. Business Premium does not upgrade every Windows installation to Enterprise or make every Windows policy applicable. Desktop Office, Intune Suite and premium Teams branding are not implied by Intune Plan 1.

Intune Remediations is **not** required for the proposed brand-package detection/install path. If later selected, verify the published Windows Enterprise E3/E5, Education A3/A5, or Windows VDA per-user requirements; Intune Plan 1 or Business Premium alone must not be treated as proof of entitlement. Frontline, education and device-only alternatives require their own actual user/enrollment eligibility review. Device-only licensing does not substitute for all user-based management, MAM or Conditional Access capabilities. No license counts, purchasing advice, automatic subscription switching or tenant license assignments belong in this proposal.

The target also needs supported enrollment/join, MDM authority and scope, API consent/Intune RBAC, device availability and enrollment readiness, required connectors, approved contacts/URLs and recovery access. These are bootstrap/permission gates, not product licensing. No license purchase/assignment, connector setup, Apple/Android binding, group-wide auto-enrollment or access-policy enforcement occurs merely because this proposal exists.

## Preparation Without Devices

Keep preparing the repository when devices are unavailable; do not provision a Cloud PC/VM, enroll this workstation, request pilot membership, or incur costs just to advance preparation. No device availability date is assumed.

| Work | Can Proceed Without Devices | Evidence Boundary |
| --- | --- | --- |
| Portable policy definitions | Author exact native payloads, logical references, setting ownership, supported-edition constraints and rollback notes. | Local/schema validation only; applicability on a real endpoint remains unverified. |
| Brand package | Prepare source assets and install/detect/uninstall behavior; validate hashes, owned paths and safe packaging locally. | Local tests do not prove system-context installation, policy ordering or rendered wallpaper/lock screen. |
| Unassigned previews | Produce object-write previews with no assignments or automatic targeting. | Preview is not consent to create objects, modify defaults or publish apps. |
| Unassigned tenant objects | Only after separate exact-preview approval, create/read back selected objects without assignments. | API readback and repeat NoChange are control-plane checks, not successful device deployment. |
| Enrollment, assignment and device acceptance | Deferred until actual eligible pilots and explicit assignment approval exist. | Do not replace missing device evidence with passed checks, broad groups, MAM user assignments or simulated compliance. |

Use separate preparation, unassigned-control-plane and device-acceptance results. Preserve unresolved connector, licensing and external-management questions; mark device checks deferred, not passed. Existing global enrollment defaults, default Company Portal branding and other tenant-wide settings can affect users without enrolled devices and remain separately protected.

The active definition owns a device-scoped `DesktopImageUrl` string in a stable Graph v1.0 custom Windows profile. Its asset checksum and local file URL are pinned; applicability is restricted to eligible corporate Windows 11 single-session Enterprise/Education and Cloud PC scenarios, excluding Link, multi-session and personal devices. Applicability metadata is a review constraint, not an assignment filter or enforcement mechanism. Local artwork delivery, native preview/write automation and a separate lock-screen package/policy draft exist. The latter is not promoted to the active definition; neither configuration preparation nor unassigned staging is complete endpoint delivery.

```powershell
& ./endpoint/intune/Test.ps1
& ./endpoint/intune/Test.ps1 -Package
```

The default check validates the reviewed local payload, scope exclusions, empty targeting and artwork checksum without filesystem changes. `-Package` runs Windows PowerShell 5.1 against a unique temporary fixture, checks its file ACLs and removes that fixture afterward. It tests absent/default detection, install, no-change reinstall, tamper detection and owned repair, bad-source/unsafe-ACL refusal, unowned-file preservation, repeat uninstall and directory-junction refusal. Neither mode contacts the tenant or changes production ProgramData, wallpaper, registry or enrollment. Neither simulates successful device acceptance.

### Build And Intune App Contract

```powershell
& ./endpoint/intune/branding/Build.ps1 -StageOnly
& ./endpoint/intune/branding/Build.ps1 -DownloadTool
& ./endpoint/intune/branding/Build.ps1
```

`-StageOnly` validates and stages the three installer inputs without downloading or running the content-prep tool. `-DownloadTool` permits downloading only the pinned official executable into ignored local tooling if absent. The build accepts only tag `v1.8.7`, SHA-256 `c1ba45b5cb939e84af064bb7ff4b38fb3dfe33c8dc1078fd9b157672eae671f6`, and a valid Microsoft signature. An explicit `-ContentPrepTool` path may supply that same verified binary. No global tool installation or elevation prompt is used.

Output is under ignored `private/endpoint/intune/brand-package/1.0.0/`: `content/BrandAssets.cmd`, `content/BrandAssets.ps1` (UTF-8 BOM), `content/wallpaper.png`, `output/BrandAssets.intunewin` and `build.json`. The tool is outside installer content. Source/definition/tool and artifact hashes are recorded; an unchanged repeated build reports NoChange and reuses the verified encrypted artifact. A fresh encrypted package is not claimed byte-identical to another fresh encryption.

| Future Win32 App Setting | Reviewed Local Contract |
| --- | --- |
| Name / version / context | `LeafIT-WIN-APP-BrandAssets-Corporate`, `1.0.0`, System. Native payload/signing/applicability approval and upload/create implementation are still required. |
| Install | `BrandAssets.cmd -Mode Install` |
| Uninstall | `BrandAssets.cmd -Mode Uninstall`. The wrapper resolves SystemRoot and native 64-bit Windows PowerShell internally because Intune does not expand uninstall environment variables. It isolates the child module path without changing the parent environment. Exit 0 means success/NoChange; exit 1 means failure. No reboot is initiated. |
| Detection | Upload the staged `BrandAssets.ps1` as the custom script without arguments; do not run it as 32-bit. Default mode is Detect: matching version/hash and safe ownership/ACLs produce exit 0 plus stdout; absent/unsafe/tampered content produces exit 1 without stdout/stderr. Signing policy still needs explicit review before app creation; this local draft is not signed. |
| Scope / delivery order | Supported corporate Windows single-session only for this first package; no Link, multi-session, personal-device or automatic targeting. Prove package delivery before separately assigning personalization. |

The package runs only in 64-bit Windows PowerShell 5.1. Production writes require system/admin context and the exact owned path `C:\ProgramData\LeafIT\Branding`; only SYSTEM/Administrators may write and standard Users receive read/execute access. Existing untrusted owners/ACLs, reparse points, unowned images and unknown/different receipt versions fail closed rather than being adopted. Version upgrades require their own reviewed migration. Removal preserves unrelated files, changed artwork and unowned empty directories. It does not promise restoration of a previous wallpaper or manage the personalization policy.

`-IsolatedTest` is only for a unique `LeafIT-BrandAssets-Test-<GUID>\Branding` child of the current temp directory and adds the test user's write access there. It cannot redirect production installation elsewhere, and production commands never use it. System-context/IME installation, actual device support, screenshot/logon/reboot behavior and tenant-side app/policy readback remain unverified until later approved stages.

### Version 1.1.0 Local Draft

[branding/drafts/1.1.0/desired.json](branding/drafts/1.1.0/desired.json) defines a separate, unassigned two-image candidate. It preserves the existing package/policy logical keys and adds only the pinned local lock-screen file plus `./Vendor/MSFT/Personalization/LockScreenImageUrl` in the same owned profile. It does not introduce a competing personalization profile or use an external image URL.

```powershell
& ./endpoint/intune/Test.ps1 -Draft
& ./endpoint/intune/Test.ps1 -Draft -Package
& ./endpoint/intune/branding/Build.ps1 -Draft -StageOnly
& ./endpoint/intune/branding/Build.ps1 -Draft
& ./endpoint/intune/Deploy.ps1 -Draft -CheckOnly
& ./endpoint/intune/Deploy.ps1 -Draft
```

The test/build commands and `Deploy.ps1 -Draft -CheckOnly` are local-only. The final `Deploy.ps1 -Draft` performs verified target GET reads using an existing authenticated session; it never changes the tenant. Add `-DownloadTool` to the build only when the already documented pinned tool must be downloaded. Draft output is isolated under ignored `private/endpoint/intune/brand-package/1.1.0/`; `content/` contains the versioned runtime as `BrandAssets.ps1`, the unchanged native wrapper, `wallpaper.png` and `lock-screen.png`. The `.intunewin` artifact and build hashes are separate from version 1.0.0. Repeated unchanged builds reuse the verified artifact and report NoChange.

| Draft Behavior | Limit |
| --- | --- |
| Fresh install / detection | Both verified image hashes and the explicit v1.1.0 two-file receipt are required; missing or unsafe content is not detected. Sources are verified before any target path/receipt is created. |
| Legacy upgrade | Only the exact protected v1.0.0 receipt and matching installed desktop image can migrate. An existing unowned lock-screen file, changed legacy content or unknown version blocks migration. Unchanged desktop bytes/timestamp are retained. |
| Repair / withdrawal | A valid v1.1.0 receipt permits repair of owned missing/changed files from verified sources. Uninstall prechecks both files and refuses changed artwork before removing either; unrelated files remain. The old runtime/receipt remains the old package's responsibility until migration. |
| Delivery safety | No registry, wallpaper setting, enrollment, app upload or assignment is changed by these commands. The draft retains corporate single-session Enterprise/Education, x64 and Windows 11 24H2 minimum constraints; no Link, multi-session, personal-device or Pro-mode bypass is added. |

The separate runtime keeps the current v1.0.0 source, active [desired.json](desired.json) and existing artifact/evidence hashes intact. Tests execute fresh install/detect/NoChange, bad-second-source and unsafe-file-ACL refusal, tamper-safe removal/repair, the actual v1.0.0-to-v1.1.0 migration and preservation of unrelated data inside a unique temporary fixture. This is not proof of SYSTEM/IME execution or actual OS image rendering.

`tenantApplyAllowed=false` is explicit, and `Deploy.ps1 -Draft` is preview-only. Do not replace the active definition or reuse its closed approval receipt to publish this candidate. Two-setting allowlisted readback, the guarded content/journal migration library and the [explicit migration CLI](#migration-cli-adapter) are implemented. Only the separate `-Migration110` selector can route this isolated candidate into migration; default v1 and draft preview behavior remain unchanged. Before recording a receipt, review a fresh GET-only candidate snapshot and obtain separate exact-operation approval under that workflow. CLI implementation is not approval to record a receipt or execute migration. Execution still requires its own operator confirmation, a policy-approved environment and live acceptance. Policy withdrawal, previous-user-image restoration limits, actual device eligibility and endpoint acceptance remain separate gates; no devices are required merely to prepare or preview this draft.

### Content And Journal Migration: Local Only

```powershell
& ./endpoint/intune/Migration.ps1 -CheckOnly
& ./endpoint/intune/Test.ps1 -Draft -Migration
& ./endpoint/intune/Test.ps1 -Draft -Package -Migration
```

These checks use fake GET/mutation/storage transports, memory streams and uniquely named temporary journal fixtures. They do not open a tenant session, change active definitions, prepare the real child journal, create content versions, upload data or grant approval. Running [Migration.ps1](Migration.ps1) without `-CheckOnly` defines functions only; do not call its network-capable functions as an executor bypass.

The constructor requires matching previous target/definition/artifact bindings, saved complete zero-write NoChange evidence, exactly the two verified objects and a Published content checkpoint. Fresh GET callbacks must confirm owned fields and IDs, complete empty assignments, the currently active published version and its committed file. Cross-target state, changed active content, external owned-field drift or assigned objects are rejected.

The child retains both object IDs and immutable parent journal hash/definition/artifact/version/file provenance. It never copies the old completed upload record into the new artifact's content key. [Native.ps1](Native.ps1) persists this envelope atomically only through the explicit migration state mode at ignored `private/endpoint/intune/native-1.1.0-state.json`; the active `native-state.json` remains separate. Parent fields are whitelisted and immutable, secrets are not persisted, and a child journal cannot be opened as an active baseline journal.

The migration content wrapper reuses the native version/file/block/commit/publication protocol. It verifies both objects remain owned and unassigned, retains the previous committed file, and permits only the baseline active version or the replacement proven by its own pending/published checkpoint. The old version remains active during upload/commit. Activation occurs only after new-file commit success. Before recording Published or returning unassigned success/NoChange, the shared writer rechecks app identity/type/ownership and a complete empty assignment read; migration additionally rechecks policy identity/ownership/assignments and the retained baseline file. The guarded handoff supplies both candidate specifications to this final callback, which compares every owned app/policy field, including nested detection data and exact setting array length/order, using allowlisted image plaintext readback where necessary. Unowned service-added defaults remain excluded. Unknown, paginated or changed final state stops completion before success is returned: a new publication retains PublishPending, while a previously Published checkpoint is kept as historical evidence without reporting current NoChange. This is readback verification, not an atomic guarantee against subsequent external changes. No code deletes the old content or rolls back activation automatically.

Local tests prove one new version/file/upload/commit/publication, pending-state resume without duplication, unchanged parent state, immutable atomic child persistence, previous-version retention until commit, refusal after external activation/assignment drift, and no blind replay of uncertain migration creates. Eight activation-time regressions inject app/policy assignment, ownership or identity changes plus unreadable/paginated final assignment responses; all must reject success and preserve PublishPending without repeating uploads or commits. Ten additional final-readback cases inject nested app-detection drift, a changed policy value, missing/reordered policy settings or an unowned app default during replacement-file readback. They cover both publication and repeated NoChange: owned drift blocks completion, unowned defaults still pass, and no upload/commit is replayed. The main migration test gate requires these results. An uncertain version create while a previous version is already published deliberately stops for separate readback/review; the initial-install empty-version recovery rule is not silently generalized. Failed/expired transfer and publication recovery with an already active old version also remain explicit recovery gates.

`Invoke-LeafIntuneGuardedMigration` now runs the metadata/policy updates and content wrapper inside the existing exclusive target lock. Its explicit migration mode accepts only the isolated v1.1.0 snapshot, rejects app/policy creates and requires both preview IDs to match the retained journal. The default active executor still rejects draft snapshots. Parent journal and verification hashes are checked before child preparation and again before writes. Authorization is checked before entering each metadata operation as well as immediately before every Graph mutation and storage PUT. Revocation between objects therefore stops before the untouched object receives an UpdatePending checkpoint; uncertain writes already checkpointed are not blindly replayed.

The separate receipt contract is `migration110WriteGateReview.objectWriteApproval` with scope `UnassignedAppAndPolicyMigration110`. The design review and receipt must bind the candidate definition/artifact, tenant/subscription, exact raw preview hash, `PreviousJournalSha256` and `PreviousVerificationSha256`; a v1 create receipt is not reusable. Existing explicit-boolean, bounded expiry and fifteen-minute preview rules still apply. The offline integrated fixture revokes approval after the first metadata PATCH and between encrypted PUTs, then proves safe checkpointed resume, pending commit/publication, final readback and a zero-write NoChange repeat with the parent journal unchanged. The main `Test.ps1 -Migration` gate requires these results.

### Migration CLI Adapter

```powershell
& ./endpoint/intune/Deploy.ps1 -Migration110 -CheckOnly
```

The check command is local-only: no target approval is granted, no candidate is promoted, and production readiness, child-journal and verification files are untouched. Synthetic approvals and evidence exist only inside the temporary fixture below. Each recording/apply mode requires `OperatorApproved`; mixed modes, publication recovery and combinations with `-Draft` are rejected before private inputs or authentication. Existing `-Draft -Apply` and draft approval modes remain blocked.

After explicit approval of the candidate's unsigned 64-bit detection, system-context installation and documented platform/edition scope, record only that design decision with:

```powershell
& ./endpoint/intune/Deploy.ps1 -Migration110 -RecordDesignReview -OperatorApproved
```

This versioned local step validates current candidate provenance and existing target context, then records the hash-bound design in `migration110WriteGateReview` under the same target lock and atomic file replacement used by receipt recording. It creates no write receipt, grants no tenant-write/assignment/device authority, preserves the v1 review and root authorization, and requires no sign-in or service calls. An identical repeat returns NoChange without rewriting readiness. A different or incomplete existing design requires explicit reconciliation instead of silent replacement. Design approval does not expire with a preview, but it is valid only for the exact definition/artifact hashes; the separate receipt still needs a fresh preview and its own operator approval. Design and receipt modes cannot be combined.

Only after separate operator approval of the exact target, candidate, parent evidence and saved preview, record the one-hour local write receipt with:

```powershell
& ./endpoint/intune/Deploy.ps1 -Migration110 -RecordApproval -OperatorApproved
```

This command intentionally updates ignored local readiness authorization. Do not run it for implementation permission, design approval alone, a preview request or a test. It requires an existing verified target Azure context, current source/staged/artifact provenance, a candidate-specific design/unsigned-detection review, saved complete zero-write v1 verification and a matching GET-only draft preview no more than fifteen minutes old. It does not sign in, call tenant services, create a child journal, upload content, assign devices or execute apply. Omitting `OperatorApproved` fails before loading inputs; the flag is valid only with one explicit migration design, receipt or apply mode. The old v1 `-RecordApproval` path retains its existing semantics.

**Execution environment gate:** real Win32 content upload uses a Graph response containing an Azure Storage SAS destination. This device's DLP policy prohibits receiving that material, even transiently or in ignored/encrypted files. Do not run real migration apply here or use redaction as a workaround. Execution requires a separately approved environment where that material is permitted; a local receipt, operator flag or implementation approval does not override device policy. The offline tests use clearly synthetic, non-credential transport values only.

After separate execution approval, and only in that policy-approved environment, the explicit apply entry point is:

```powershell
& ./endpoint/intune/Deploy.ps1 -Migration110 -Apply -OperatorApproved
```

This route reuses the guarded adapter below; it does not promote or overwrite the active v1 definition. A matching design, unexpired exact write receipt, unchanged saved preview at most fifteen minutes old, current target contexts and source/staged/artifact provenance are mandatory. The exclusive target lock spans fresh comparison, child-journal preparation/resume, native updates, upload/commit/publication and verification. Approval is reread before every mutation/upload. Pending results are not completion; repeated invocation still requires valid approval and readback, never blind retry. If the preview expires or changes, obtain a reviewed fresh preview and new exact receipt rather than rewriting its timestamp or reusing the old receipt. No assignments, enrollment or device actions are included. The command is documented and mock-tested, not executed by implementation or offline checks.

The existing deployer's internal migration adapter reuses the provenance reader, approval/target checks, paginated native collection transport and guarded runner. It binds candidate hashes to the exact raw v1 parent journal/verification bytes, rejects baseline target/subscription/provenance mismatch before authentication, and revalidates source/staged/artifact hashes plus the saved approval/preview before every mutation/upload. It uses only the separate `native-1.1.0-state.json` child and `private/endpoint/intune/native-1.1.0-verification.json` evidence, leaving v1 evidence intact. Evidence must be ignored, untracked and nonredirected. The runner's deferred package reader opens the archive inside the held target lock, and releases its streams and transient encryption metadata after success, pending results or failure. The verification callback also runs before the lock is released. Caller-supplied test packages remain caller-owned.

Offline checks exercise synthetic parent binding, wrong-subscription refusal, exact raw-byte document hashing, preserved timestamp offsets and oversized-document refusal, plus the guarded runner's locked package/evidence callbacks and cleanup after success/failure.

An additional end-to-end fixture now invokes the actual `Invoke-LeafIntuneApprovedDeployment -Migration110` function and callback bodies together. Libraries load once at startup so scoped mocks can replace only input/provenance reads, target authentication/context, Graph/storage and package creation; the checkpoint boundary maps the selected child path into the real journal helper's isolated-test path. The fixture uses real document readers, preview comparison, approval-file rereads, exclusive locking, atomic checkpoint logic and separate verification writing inside a unique temporary Git repository. It revokes the temporary approval after the first metadata update, requires a stop before the next checkpoint, restores that synthetic receipt, then proves pending commit, publication and zero-write NoChange. Parent document bytes remain unchanged, no content operation is duplicated, request counts match the mocked boundaries, and packages/sessions are released after failure and success. Temporary data and scoped mocks are removed afterward. `Test.ps1 -Migration` requires `MockedActualAdapterCallbacksVerified`.

The separate migration receipt constructor is now implemented in [Executor.ps1](Executor.ps1), and `Save-LeafIntuneMigrationApproval` in [Deploy.ps1](Deploy.ps1) is tested only through the temporary fixture. It requires explicit `OperatorApproved` for the exact operation; local implementation approval is not that authorization. The constructor permits only update/unchanged plans for retained unassigned IDs, creates a one-hour receipt with scope `UnassignedAppAndPolicyMigration110`, binds both parent hashes plus the target/candidate/raw preview, preserves the v1 review/receipt, and does not mutate caller readiness. Creates, stale previews, assignment/device authority, invalid fingerprints or missing design review are rejected.

The file recorder verifies existing target context without signing in or making service requests, revalidates candidate/baseline provenance under the target lock, checks saved zero-write parent verification and both retained preview IDs, then prepares a flushed temporary readiness document. It rereads all four original document hashes immediately before atomic replacement and cleans up the temporary file on failure. The fixture proves refusal without operator approval, changed-parent-ID refusal, preservation of a concurrently changed readiness document and no leftover temporary receipt; successful recording performs no authentication or tenant mutations. The existing adapter then consumes the constructed synthetic receipt for its revocation/resume tests. `Test.ps1 -Executor` and `Test.ps1 -Migration` require the constructor/recorder results.

Both repository readiness writers now use the same tenant-keyed exclusive lock: `Save-LeafIntuneObjectApproval` owns the existing v1 `-RecordApproval` path, and `Save-LeafIntuneMigrationApproval` owns the local-only migration recorder. The lock spans readiness/preview reads, validation and writing, so the v1 path cannot overwrite migration state between the final hash calculation and replacement. The fixture invokes the actual v1 writer at that late boundary, requires lock contention and unchanged readiness, and separately proves v1 recording still succeeds when the lock is available. `Test.ps1 -Migration` requires both serialization results. Hash checks plus atomic replacement are not filesystem compare-and-swap: this guarantee covers cooperating writers using this repository's lock, not manual editors, unrelated processes or independent clones/hosts. Coordinate those writers separately; do not claim arbitrary concurrent edits or revocations cannot be overwritten.

Offline CLI tests execute the actual preflight statements for permitted receipt/apply arguments and the actual input/dispatch statements against the temporary fixture; no allowed recording/apply command is invoked against the real repository by these tests. Twenty-five disallowed argument combinations are run only to prove rejection at the pre-input guard. The fixture records and repeats a design decision, records its synthetic write receipt, then exercises apply dispatch through revocation, pending commit, publication and zero-write NoChange. It then closes the consumed receipt, proves a byte-preserving NoChange repeat and rejects further apply before authentication. `Test.ps1 -Migration` requires `ConsumedMigrationReceiptClosedAndRepeatVerified` alongside the existing design, receipt, apply and shared-lock results.

After verified published readback and a zero-write NoChange repeat, close only the consumed local write authority with:

```powershell
& ./endpoint/intune/Deploy.ps1 -Migration110 -CloseApproval -OperatorApproved
```

This local-only mode requires matching target/candidate/parent receipt bindings, the retained Published child, exact approved preview and saved complete zero-write migration verification. Receipt/preview expiry does not prevent closure. The existing shared lock, bounded ignored/untracked evidence reads and atomic readiness replacement remain in use. Closure preserves design/v1 state, receipt history, artifacts and journals; it sets migration/root write authorization and ready flags false, records the closed reason/time, and makes further apply require new approval. Identical closure repeats are NoChange without rewriting readiness. It does not sign in, query Intune, upload, change assignments or delete deployment evidence. Closure cannot be combined with recording, checks or apply.

CLI implementation does not grant actual execution approval. Real readiness/approvals are unchanged by implementation and checks; only a separately approved invocation of the relevant recording command may change them. Design-only recording is not write-receipt approval, and recording a receipt does not execute it. Do not manually invoke the internal adapter or bypass device policy. Actual service transports and production migration journal/evidence behavior remain unverified on a tenant; execution-environment approval and live acceptance remain separate gates. Mocked end-to-end success is not live migration acceptance, SYSTEM/IME delivery, device rendering or a clean-tenant rebuild.

## Resume And Pending Actions

Before resuming, reconcile the private policy and branding verification, retained journals and closed receipts with the current source. A completed unassigned deployment is not an unfinished assignment: do not recreate its objects, re-upload unchanged content or reopen its consumed receipt to advance a checklist. Old readiness notes and conversation summaries can predate the completed deployment evidence.

| Pending Gate | Required Next Action | Without Eligible Devices |
| --- | --- | --- |
| Targeting and assignments | Review explicit corporate/workload groups, filters, setting conflicts, exclusions and a fresh assignment preview. Require separate pilot assignment approval. | Prepare the design; keep assignments deferred. |
| Defender EDR | Verify the current-target connector, qualifying entitlement and supported secret-safe readback before selecting the gated definition. | Review prerequisites without retrieving onboarding packages or secrets. |
| Platform enrollment | Verify Apple/Google enrollment bootstrap, mobile brokers and actual user/device entitlements for the selected platform. | Document missing prerequisites; do not invent credentials or enable enrollment implicitly. |
| Device acceptance | Prove SYSTEM/IME delivery, sign-in, rendered artwork, hardware support, encryption/LAPS recovery and MAM data lifecycle on eligible pilots. | Remain deferred, never passed by local or control-plane checks. |
| Portability and publication | Test another eligible tenant separately; publish only explicitly authorized source after private-boundary review. | Run offline checks now; neither source publication nor second-tenant acceptance is automatic. |

Keep target-specific status and the selected next action in ignored private evidence. A continuation request does not supply missing pilot devices, approve a new assignment or authorize a parked device factory. If only these gates remain, document the blockers and retain recovery evidence rather than creating a new workload to avoid stopping.

## Rollout And Acceptance

1. **Discover and agree ownership.** Review live policies, settings/GPO/vendor overlaps, assignments, licensing and supported device scenarios. Approve the exact setting catalog, minimum bundles, logical groups, recovery plan and any genuinely manual/API-limited step.
2. **Prepare unassigned definitions now.** Test local JSON/naming/references, package hashes, safe install/detect/uninstall and API schemas without waiting for devices. Preview object writes independently; create unassigned tenant objects only after their exact preview is approved. Defer actual group/filter targeting, assignments and device checks until pilots and their support/recovery path exist.
3. **Pilot visible branding and report-only/audit security changes.** Verify Company Portal, the brand package, desktop/lock screen across logon/reboot and resolutions, application startup, sign-in/SSO, networking, Defender health, update/reboot behavior and policy conflicts. ASR and applicable security controls have feature-specific audit stages; configuration/compliance profiles do not have a universal report-only switch.
4. **Progress security and assignments deliberately.** Verify recovery-key escrow before encryption, LAPS recovery permissions without exposing passwords, security logs and app compatibility before enforcement. Compliance reporting is proven before any separately approved Conditional Access dependency. Promote reviewed groups/filters and compare device results; never copy the prior account-migration risk waiver into this endpoint rollout.
5. **Prove replay and recovery.** Read back policy/app/assignment state, show NoChange repeat apply, uninstall/withdraw only owned test settings, and document tattooing/reversal limitations. Test another eligible tenant using fresh private inputs, enrollment/bootstrap and actual devices. Configuration recreation does not restore device trust, certificates, recovery keys, users' data or enrollment history.

An unassigned policy's existence is not deployment success. An assigned policy with pending/error/conflict or no eligible device is not accepted coverage. Device-side screenshot/log evidence must be private and must not expose credentials or recovery material. Offline validation does not prove CSP support, enrollment, a successful reboot, VDI compatibility or a clean-tenant rebuild.

For AVD multi-session, use only its supported compliance subset and device-targeted compliance policies; do not inherit every physical-device health rule. Autopilot/ESP and ordinary Windows update-ring profiles are not supported for that branch. Do not clone an already Intune-enrolled image or roam enrollment/identity tokens with FSLogix. Native user-scope support does not make user-context application deployment or Available-app intent supported. Validate current multi-session documentation per setting, and keep host provisioning/image lifecycle with its selected owner.

For Windows 365 Link, use the documented Windows CPC operating-system SKU filter, not a guessed model/name substring. Link does not run local apps or remediation scripts, has no Autopilot/device-preparation scenario, and does not run the normal Defender Malware component. Its built-in protected security posture is not replaced by the desktop baseline. Only the documented Device Health compliance subset applies; separately verify supported EDR sensor onboarding and native CSP settings. Sleeping Link devices do not check in until awakened. Do not label an unsupported app's permanent Pending install state as successful deployment.

## Review Decisions

1. **Approved scope:** corporate Windows/Cloud PCs, AVD multi-session, Link, corporate macOS, corporate iOS/iPadOS, corporate Android Enterprise and personal iOS/Android MAM only. Implement separate supported branches; actual rollout order and pilots are still reviewed.
2. **Approved design:** naming examples, one-setting/one-owner conflict model, local Windows package delivery and enforced corporate backgrounds where supported. No enforcement on personal devices or SKU/appliance workaround is approved.
3. **Approved next stage:** local automation plus read-only target discovery. Propose actual pilot cohorts and recovery/exclusions from evidence; no All users/All devices assignment is implied.
4. **Permission bootstrap approved; readiness still pending:** the reviewed delegated `Implementation` scope request may be approved through explicit native Microsoft sign-in/consent. This is separate from discovery and does not authorize role grants, purchases, license assignments or connector changes. Verify actual token scopes, Intune RBAC, licensing, enrollment, platform connectors/tokens and support/privacy inputs privately before writer readiness is claimed.
5. **Pending apply:** review exact setting payloads, native platform/app compatibility, logical references and fresh write/assignment previews before any tenant/device apply. No deployment approval is inherited from the earlier branding/account work.

## Sources

Planning references checked 2026-10-15; recheck the exact template/CSP/API at implementation:

- [Microsoft Intune deployment/migration guidance](https://learn.microsoft.com/intune/fundamentals/setup-migration)
- [Create task-focused configuration profiles and separate user/device settings](https://learn.microsoft.com/intune/device-configuration/create-device-profile)
- [Windows Personalization CSP, local file URLs and edition restrictions](https://learn.microsoft.com/windows/client-management/mdm/personalization-csp)
- [Intune support and limitations for AVD multi-session](https://learn.microsoft.com/intune/solutions/azure-virtual-desktop-multi-session)
- [Windows 365 Link management and unsupported features](https://learn.microsoft.com/windows-365/link/device-management-overview)
- [Windows 365 Link supported CSP subset](https://learn.microsoft.com/windows-365/link/configuration-service-provider-support)
- [Windows 365 Link SKU-based assignment filter](https://learn.microsoft.com/windows-365/link/create-intune-filter)
- [Avoid endpoint-security/baseline setting conflicts](https://learn.microsoft.com/intune/device-configuration/endpoint-security/manage-policies)
- [Microsoft Intune licensing and device-only limits](https://learn.microsoft.com/intune/fundamentals/licensing)
- [Business Premium security components](https://learn.microsoft.com/microsoft-365/admin/security-and-compliance/m365bp-security-faq)
- [Defender for Business, EDR and licensing boundaries](https://learn.microsoft.com/defender-business/mdb-faq)
- [Windows 365 qualifying licenses and separate service requirements](https://learn.microsoft.com/windows-365/enterprise/requirements)
- [Separate Intune Remediations requirements](https://learn.microsoft.com/intune/device-management/tools/deploy-remediations)
- [Graph delegated permission descriptions and admin-consent requirements](https://learn.microsoft.com/graph/permissions-reference)
- [Settings Catalog create permission alternatives](https://learn.microsoft.com/graph/api/intune-deviceconfigv2-devicemanagementconfigurationpolicy-create?view=graph-rest-beta)
- [Company Portal branding-profile create permissions](https://learn.microsoft.com/graph/api/intune-wip-intunebrandingprofile-create?view=graph-rest-beta)
- [Company Portal branding-profile update permissions](https://learn.microsoft.com/graph/api/intune-wip-intunebrandingprofile-update?view=graph-rest-beta)
- [Current Intune script API permission family](https://learn.microsoft.com/intune/developer/configure-graph-api-access#intune-permission-scopes)
- [Health/remediation script list permissions](https://learn.microsoft.com/graph/api/intune-devices-devicehealthscript-list?view=graph-rest-beta)
- [Stable Win32 app fields and minimum Windows release](https://learn.microsoft.com/graph/api/resources/intune-apps-win32lobapp?view=graph-rest-1.0)
- [Stable native PowerShell detection-rule shape](https://learn.microsoft.com/graph/api/resources/intune-apps-win32lobapppowershellscriptrule?view=graph-rest-1.0)
- [Win32 command lines, uninstall expansion and detection behavior](https://learn.microsoft.com/intune/intune-service/apps/apps-win32-add)
- [Native content-version create](https://learn.microsoft.com/graph/api/intune-apps-mobileappcontent-create?view=graph-rest-1.0)
- [Native content-file create and upload states](https://learn.microsoft.com/graph/api/resources/intune-apps-mobileappcontentfile?view=graph-rest-1.0)
- [Native file commit and transient encryption metadata](https://learn.microsoft.com/graph/api/intune-apps-mobileappcontentfile-commit?view=graph-rest-1.0)
- [Azure block upload](https://learn.microsoft.com/rest/api/storageservices/put-block)
- [Azure block-list commit](https://learn.microsoft.com/rest/api/storageservices/put-block-list)
- [LeafIT house style and existing service-ready assets](../../branding/README.md)