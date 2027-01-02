# Application security verification for the document release

This review covers the Antifraud Personal and Professional web portals,
their server routes, the document Gateway, and the identity, storage,
signing, external provider and ERP connections that those workflows use.
It includes invoice intake and accounting, linked originals, delivery
and service acceptance, agreements and education booklet export. Native
physical QR verification needs separate device and mobile security evidence.

The [release register](asvs-5.0.0-level3-status.csv) lists all 345 requirement
IDs for the Level 3 review, including the Level 1 and Level 2 requirements.
Its IDs, levels, chapters and sections come from the pinned
[OWASP ASVS 5.0.0 CSV](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)
with SHA-256
`98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`.
The format follows the Connect Health security register. The evidence entries
below come from Antifraud.

- **APPLICABLE** means the requirement concerns an enabled or planned
  component in the release scope. **REVIEW_REQUIRED** requires a documented
  applicability decision against the enabled services and their configuration.
- **PARTIAL_EVIDENCE** identifies an exercised behavior for a requirement
  and the boundary covered. **OPEN** awaits sufficient supporting evidence.
- **PENDING** in the Test Network column means the requirement has no
  accepted Test Network result for this release register.

The baseline recorded 46 requirements with partial evidence. The register
now records 59 with partial evidence and 286 open requirements. Level 3
conformance remains unestablished. Each result needs
the tested revision and environment, the observer, acceptance criteria,
the observed outcome and a durable reference to supporting evidence.
Record the reason and reviewer for any later inapplicability decision.

## Cold restoration of the document Vault

The native PostgreSQL 17.6 fixture closed its writer connections and
restored a logical schema backup into a newly created local database.
A fresh Vault and wallet recovered the exact invoice PDF, UBL and
payment receipt using separately supplied key material. The committed
signature and receipt bindings, payment and outstanding balances recorded by
the settlement fixture, and existing revocations survived restoration.
An unrelated tenant and incorrect keys could not recover the originals.
Inspection of the backup data found none of the selected plaintext
document markers, owner reference, receipt content ID or key material.

The separate authority Vault now records the protected address of each
explicit grant withdrawal before the document Vault updates its indexes.
A local PostgreSQL snapshot taken before withdrawal reopened against
the current Firestore authority Vault. It rejected the withdrawn file in
discovery, direct retrieval and grant replay while preserving the
installation's separate grant. A standing rule withdrawn after the
snapshot could not issue further grants. The current access decision
also held when updating the working document Vault failed. Reads failed
closed when the withdrawal Vault was unavailable. The configured Gateway
also exercised invoice and settlement readback through encrypted POST.
Both local portal browsers used Node SDK 0.16.1 to create and withdraw
future accounting access. Independent Firestore Vault readback confirmed
the protected withdrawal markers after those browser requests.

This is local evidence for object and tenant isolation and current grant
withdrawals under ASVS V8.2.2, V8.3.2 and V8.4.1. Hosted backup protection,
retention, operator restoration and reconciliation of custody or
authority changes still require acceptance.
[PostgreSQL cold-restore test](../../test/vault-confidential-artifacts.postgres.mjs) · [Withdrawal after snapshot](../../test/vault-disclosure-revocation-recovery.integration.mjs) · [OWASP ASVS authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)

## Evidence from shared components

The configured Gateway exercised the protected section catalog and
approval in the SOS PostgreSQL Vault. The registered Node SDK used only
encrypted POST for listing, original filing, linked filing and exact
download after restart. The same original could not be retrieved by the
section compatibility route or the general artifact route. Withdrawal of
the linked provider stopped its download. Withdrawal of the catalog
withheld the remaining selection. This provides local evidence for
ASVS 5.0.0 V8.2.2 and V8.3.1. The deployed role matrix and catalog
enrollment still require acceptance.
[Configured section tests](../../test/firestore-invoice-index.emulator.mjs)

Use an existing test result when the same shared component, revision and
security contract apply. Record the dependency version, the relevant
configuration and the authority boundary exercised by the original test.
A separate portal, provider registration or deployment needs its own
acceptance of the surrounding controls. Apply exclusions against the enabled
features of this release and retain the justification for each affected ID.

| Area | What can be reused | Antifraud acceptance |
| --- | --- | --- |
| Browser and files | Shared input validators, response rendering and file size, type and download checks where the portals use the same code. | Verify response headers and browser behavior at both deployed portal origins. Exercise the actual upload and linked-original paths with their scanner and provider authorization. |
| Authentication and recovery | Shared session and profile guards with the same operation and policy. | Verify the actual provider, factor policy, device enrollment, revocation and recovery for both portals. An organizational contact challenge is evidence for organization admission. Verify that it cannot start or recover an authenticated session. Keep ASVS 6.3.3 and 6.6.1 open until the deployed authentication routes are assessed. |
| Gateway and document access | Local evidence for shared Communication validation, token audience and claims, exact-version retrieval and bounded scope. | Exercise the encrypted POST path through each deployed portal, Gateway and registered accounting installation. Prove denial of another tenant and withdrawal during access. |
| External integrations | Shared client checks for endpoint policy, token scope, expiry and response correlation. | Review each active payment and accounting registration, its credential source and revocation, and its permitted operations. Clinical payer and health record integrations retain their own scope. |
| Signing and transport | Reusable proof verification and transport adapter tests for the same configured binding. | Verify the hosted TLS endpoints, signer identity and key protection, permissions, rotation and recovery for the exact signing service. Keep any hardware custody claim scoped to the independently verified key operations. |
| Data protection and operations | Shared storage, replay, dependency and log-redaction tests where the same adapters are enabled. | Check the deployed configuration for retention, backup and restore, actual production lockfiles and images, and whether logs or telemetry contain confidential data. |

Record the reused source and the Antifraud acceptance result separately in
the release evidence. A component result supports only the control and
boundary it exercised. The register retains its current verification statuses.
[OWASP ASVS 5.0.0 authentication](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)

The hosted Gateway startup test rejects an invoice index with registered
custody but without encrypted index reads. It also verifies that startup
succeeds when the read operation is configured and closes the authority on
rejection. This is local evidence for configuration enforcement. Test Network
must still exercise authorized reads and revocation through each deployment.
[Configured Gateway test](../../test/document-access-token-resolver.test.mjs)

The protected invoice Communication registry binds custody to an admitted
client and assignment or accounting installation. Local Firestore tests
verify that a foreign installation or source receives no custody, a token
refresh retains the registered scope, and a withdrawal during lookup denies
the pending request. The tests also verify that a changed custody generation
changes the enrollment version. The live custody provider and registered
encrypted browser and ERP journeys still require deployed verification.
[Communication enrollment tests](../../test/firestore-invoice-communication-admissions.emulator.mjs)

[OWASP ASVS 5.0.0 configuration](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)

## Local evidence and its limits

| Register key | Observed behavior and limits | Evidence |
| --- | --- | --- |
| `paid-license-sequence` | The local SOS Gateway service started a CAD 2.50 purchase of two seats for a synthetically enrolled controller. It verified the completed provider session before seat allocation. A separate Node worker loaded the mounted issuer authority and resolved the same current seller and buyer enrollment for Checkout readiness and invoice approval. The Stripe credential stayed in the issuer process. The local portal module called only the required invoice operations over an owner-only Unix socket. The established Gateway path retained registered encrypted POST and withheld unauthorized or retargeted requests. The issuer runtime checked the exact buyer, Offer, currency and amount against Stripe. It reopened the protected approval after the provider call and allowed staging only for the same current decision. A denied or redirected job was withheld before a provider request or filing. The mounted issuer checks the current approval and exact manifest before signing. The authority contract test exercises altered bytes and withdrawal during signing. The registered Gateway composition checks that both delivery and replay obtain the same approved proof from custody. Replay preserved the seat count, approval and invoice collection. The real local ERPNext installation returned the same draft and three exact private originals. The browser opened the hosted Stripe Checkout. Entry through CH Professional and recovery on deployed authorities still require verification. | Gateway buyer and Order authorization at `e98bb95d`, [Provider binding](../../test/paid-checkout-provider-binding.test.mjs), [Fresh Sandbox and ERPNext evidence](../DOCUMENT_PRODUCT_ACCEPTANCE.md#professional-licence-purchase-and-accounting-retrieval) |
| `checkout-response-budget` | The Stripe Sandbox readback rejects a Checkout response larger than 1 MiB even when its invoice and payer fields match. The test also exercises an oversized response streamed without a declared length and confirms that the reader cancels it before the issuance check can use it. The shared reader preserves the existing GXDCH size boundary. A read-only Stripe Sandbox recheck accepted a previously paid CAD 2.50 licence Checkout and rejected the same Checkout when the expected amount was changed. | [Stripe Sandbox provider binding tests](../../test/paid-checkout-provider-binding.test.mjs), [Stripe Checkout retrieval](https://docs.stripe.com/api/checkout/sessions/retrieve) |
| `paid-licence-offer-withdrawal` | Antifraud Gateway `d7e367c` on Node.js 26.15.1 exercised withdrawal of the exact Offer after approval preparation while buyer enrollment remained active. The authority reported that the delivery authorization was no longer current and withheld the proof before calling the signer. The contract reproduced the failure before the fix. The full local Gateway suite passed 197 tests. This is partial evidence for `v5.0.0-8.3.2`. Repeat the withdrawal against the deployed Offer authority with the browser-to-ERPNext journey. | [Licence invoice authority test](../../test/professional-licence-invoice-authority.test.mjs) |
| `fresh-browser-paid-licence` | On 2 January 2027 UTC, the local SOS Chain Professional browser admitted the synthetic buyer, cancelled one real Stripe Sandbox Checkout, paid the next, and matched the same registered invoice on replay. The actual Antifraud Gateway and real ERPNext installation compared the signed PDF, UBL and original receipt. Separate employee and installation checks denied a foreign organization, an unapproved installation and access after grant withdrawal. This adds partial local sequencing, replay and authorization evidence for V2.2.3, V2.3.1 and V8.3.2. Deployed authority and Test Network remain open. | [Combined licence acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md#professional-licence-purchase-and-accounting-retrieval) |
| `sandbox-checkout-readiness` | A fresh open Stripe Sandbox session passed the registered readiness check using the Professional invoice module and the mounted issuer authority. The authority accepted the enrolled buyer and exact offer, quantity, currency and total and refused a substituted buyer, offer or total. The independent paid check refused the open session and readiness refused it after expiry. This local proof created no payment. The purchase from the Professional browser through accounting remains an end-to-end acceptance step. | [Checkout provider binding tests](../../test/paid-checkout-provider-binding.test.mjs), [issuer authority tests](../../test/professional-licence-invoice-authority.test.mjs), [Stripe Checkout Session API](https://docs.stripe.com/api/checkout/sessions/retrieve) |
| `fresh-emergency-invoice-browser-sequence` | A new browser session started care with an eligibility request still pending and read the committed Task. The resulting exact Encounter reference bound the synthetic EHR, payer Claim and clinic invoice to the same visit. Both real CH pages served the byte-exact signed PDF and separate unsigned FHIR R4 and R5 views over registered Gateway POST. Payer outage, disclosure revocation and session withdrawal were exercised against the PostgreSQL Vault. This is local evidence using synthetic payer and clinic authority. | [Emergency billing acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md#verified-invoice-originals-for-healthcare-presentation) |
| `emergency-prior-authorization-submission` | The SOS Node SDK requires a current human Task assignee and exact reviewed R4 documentation, rechecks the submission grant around the payer call and reserves the authorized transaction once. The SDK test denied a changed response revision. The paired local browser denied submission before the reviewed form was completed, submitted it once through the Professional BFF, and checked that the Gateway Task remained in progress. The browser received only the review status. The EHR and payer were synthetic and the reservation used local transactional state. Deployed EHR approval, durable reservation and payer acceptance remain open. | [Emergency billing boundaries](../DOCUMENT_PRODUCT_ACCEPTANCE.md#united-states-payer-interoperability-boundaries), [HL7 PAS submission](https://hl7.org/fhir/us/davinci-pas/en/OperationDefinition-Claim-submit.html) |
| `emergency-claim-sequence` | The Professional worker withheld an open Encounter's Claim and created a local receipt only after obtaining the versioned payer acknowledgement. In the reimbursement test the payer accepted the Claim, the response was lost, and the worker recovered the same Claim through conditional creation. The later adjudication and reimbursement used the same Claim and exact signed invoice. The linked local browser and billing run checked that the submitted Claim retained the independently assigned clinical Encounter reference from the browser handoff. The clinical authority and payer were synthetic. Repeat against the enrolled Test Network fixtures and preserve care initiation during payer outage. | [Scoped Claim and lost acknowledgement fixture](../../test/helpers/health-portal-payer.mjs), [Registered emergency settlement](../../test/firestore-invoice-settlement.emulator.mjs) |
| `qualification-holder-presentation` | The local SOS wallet route used a configured trust anchor and exact HTTPS issuer for the reviewed ML-DSA-65 qualification. The integration test refused a certificate for another key and a presentation with a different challenge. The Fabric exercise verified the exact credential through a local relying party, consumed the result once, and withheld a second result after committed revocation. This is local signature, replay and authorization evidence. External wallet and verifier acceptance and Test Network custody remain open. | [Fabric qualification presentation](../DOCUMENT_PRODUCT_ACCEPTANCE.md#local-fabric-handoff-to-sos-chain-wallet-issuance) |
| `communication-envelope` | The shared Communication reader opened a valid compact envelope with synthetic enrolled ML-KEM and ML-DSA keys. It rejected the same envelope after a ciphertext change, a different signing key and a signed message bound to another client or route. Invalid envelopes produced one generic error. This is local component evidence. The Gateway entry point, durable replay and deployed custody retain separate acceptance. | [Authenticated Communication test](https://github.com/antifraudservices/antifraud-data-utils-ts/blob/aef13cbf77e526ffa6eae71a327675bae69eabdb/test/authenticated-didcomm-communication.test.mjs) |
| `access-policy` | The release guide defines document scopes and rules for exact originals, permitted invoice operations, withdrawal and data returned to accounting clients. Both portals denied interactive invoice uploads and links when the assignment was withdrawn before filing, and retried the exact originals after restoration. Review the full deployed role and field inventory. | [Document release guide](../DOCUMENT_PRODUCT_ACCEPTANCE.md), `Invoice filing authorization browser evidence - 261228-utc-030651.json` in the local evidence archive |
| `identity` | Tests enforce signed access tokens, configured verification keys, correct purpose, expiry, audience, client, registered assignment and operation scopes. The Firestore test reconstructs the exact token admission. The managed supplier profile checks its separate audience and operation scope, current supplier admission and independent destination. The Firestore emulator withheld a delivery when the supplier lost its admission during filing. The protected admission registry persisted a supplier token withdrawal across clients, rejected readmission and enforced the stored operation ceiling. The live callback checked the exact issuer service. A protected service approval adds a separate controller decision, verified supplier and live assignment check. Withdrawing a service during an admission lookup stopped the same valid token without changing its expiry. Deployed login, recovery, issuer enrollment and token lifecycle require environment evidence. | [Token and runtime tests](../../test/document-access-token-resolver.test.mjs), [durable admission test](../../test/firestore-document-admissions.emulator.mjs) |
| `portal-source-session` | The composed source issuer and Gateway shared a protected document session in Firestore emulation. An enrolled subject received the exact invoice. A foreign subject could not obtain a token. A second Firestore client withdrew the session during the Gateway's approval lookup. The active token then failed at the HTTP boundary and the source issuer could neither issue a replacement nor restore the withdrawn binding. Browser login verification and the exact assignment approval remain deployment inputs. | [Issuer, delivery and session withdrawal test](../../test/firestore-addressed-invoice-intake.emulator.mjs) |
| `portal-firebase-login` | The Firebase Admin adapter verified a recent sign-in and checked account revocation, origin, provider, project, tenant and assignment before issuing a host-only cookie. With the Firebase Auth and Firestore emulators, the exchange withheld the cookie until the assignment was approved, preserved the enrolled subject and capped the session at the cookie's expiry. Disabling the Firebase account blocked cookie resolution and readback of its document session. The hosted login and approval directory require environment evidence. | [Session exchange contract](../../test/firebase-document-portal-session-exchange.test.mjs), [Firebase Auth and Firestore composition](../../test/firebase-document-portal-login.emulator.mjs) |
| `portal-firebase-signout` | The same-origin POST withdrew the exact enrolled session in the protected registry before expiring its cookie. Firestore emulation denied authoritative readback of the withdrawn admission and still accepted a second admission. Repeating sign-out was safe. The route withheld cookie expiration on a storage error. | [Session-end contract](../../test/firebase-document-portal-session-exchange.test.mjs), [Firebase Auth and Firestore composition](../../test/firebase-document-portal-login.emulator.mjs) |
| `portal-firebase-assignment` | The Firebase project, optional tenant, portal client and UID selected a protected assignment. The exercise denied an unapproved decision, other login tuples, unsupported document scopes and a withdrawal during live verification. The Firebase session composition required the current revision and denied an earlier admission after reapproval. This covers the local authority contract. The deployed operator and assignment verifier require separate evidence. | [Protected assignment test](../../test/firestore-firebase-document-assignments.emulator.mjs), [Firebase session composition](../../test/firebase-document-portal-login.emulator.mjs) |
| `portal-firebase-persistence` | The composed runtime persisted cookie enrollment and source admission in protected Firestore. An independent Node process loaded the Gateway session authority and read the active session. It denied both the cookie and admission after assignment withdrawal. Reapproval left the prior session denied. Signing out of a fresh session invalidated its existing admission in the other instance. This is local Firebase and Firestore emulator evidence. | [Durable Firebase sessions](../../test/firestore-firebase-document-portal-sessions.emulator.mjs) |
| `portal-vault-session-parity` | The Personal and Professional Next BFF session handlers used the existing Firebase identity and assignment guards with the SOS PostgreSQL Vault. An independent Gateway process resolved the exact admission. It denied the session after assignment withdrawal, after reapproval of that assignment under a new revision, and after ending a newly enrolled session. The other host could not resolve the first session. The test inspected the protected records and confirmed that the direct session collections stayed empty. Deployment expiry cleanup and the hosted issuer and cookie settings still need their own evidence. | [Local session restart and withdrawal test](../../test/firestore-firebase-document-portal-sessions.emulator.mjs) |
| `portal-invoice-custody` | The Firestore integration validated a signed token against the live assignment and exact browser session before opening custody. It rejected a foreign subject, an unadmitted token, a different session for the same user, and withdrawal while the custody provider was opening. The local hybrid profile used the SOS Firestore Vault for the session and a separate PostgreSQL Vault for the exact invoice original. After restarting the Gateway it served the authorized original through encrypted POST, refused the other profile and denied the same token after session closure. The Firebase Auth emulator also exercised both BFF session handlers with separate named Firestore databases. Deployed runtime registration and custody require acceptance. | [Composed intake profile](../../test/firestore-addressed-invoice-intake.emulator.mjs), [hybrid Gateway profile](../../test/firestore-invoice-index.emulator.mjs), [Firebase portal session test](../../test/firestore-firebase-document-portal-sessions.emulator.mjs) |
| `standing-invoice-authorization` | The registered request binds an invoice and accounting connection to an authenticated source session. Exact replay retains one rule in protected storage. Another profile cannot withdraw it. Withdrawal uses the historical seed binding after issuer trust is withdrawn and the direct rule routes are closed. This is local evidence for session and replay checks and scope enforcement. Both local browsers repeated create and withdrawal through the registered BFF with SDK 0.16.1 and authoritative Vault readback. Hosted authority and authenticated deployment remain open. | [Standing authorization journey](../DOCUMENT_PRODUCT_ACCEPTANCE.md#authorize-future-invoices-from-a-verified-supplier), [Vault integration](../../test/firestore-invoice-index.emulator.mjs) |
| `accounting-enrollment` | The Firestore emulator reopens encrypted accounting connection approvals across Gateway clients. It checks live organization verification, exact role and installation binding, reduced workload privileges, and connection withdrawal during authorization. Admission for actual Test Network organizations remains open. | [Accounting connection test](../../test/firestore-accounting-connections.emulator.mjs) |
| `provider` | The file adapter refuses redirects and oversized responses. The QuickBooks reader uses the approved company and exact invoice ID and checks the PDF response before binding its digest. The trusted resolver blocks unassigned originals, checks current authorization after a read and retains withdrawals across restart. Managed egress and live connection enrollment remain to be verified. | [Provider HTTP tests](../../test/linked-document-disclosure.test.mjs), [durable provider admissions](../../test/firestore-linked-provider-admissions.emulator.mjs) |
| `files` | Gateway tests reject malformed invoice PDF and XML input and a filename extension that conflicts with the declared type. The accounting SDK rejects unsupported or inconsistent XML and a document type declaration. The direct and addressed PDF paths enforce a 2 MiB original limit. Addressed intake rejected oversized PDFs, XML and link envelopes before admission or provider retrieval. Verify the remainder of the MIME profile, resource budgets and malware controls in deployment. | [Gateway invoice file tests](../../test/document-index.test.mjs), [addressed invoice size and readback](../../test/firestore-addressed-invoice-intake.emulator.mjs), Node SDK `test/ubl-invoice.test.mjs` |
| `scanner` | ClamAV 1.4.7 used a synthetic signature. Both portals rejected the marked PDF upload and linked XML, and withheld the linked original during a scanner outage. Hosted document processing now requires scanner configuration. The configured education route also denies a PDF or booklet export when the scanner blocks an original supplied by a trusted evidence adapter. The readiness route uses the same bounded scan path, rejects scanner outages and invalid replies, and recovers when the daemon reconnects. A real daemon start, stop and restart exercised readiness and authorized education exports over HTTP. The live test also accepted a clean 2 MiB supplier attachment, rejected a detection near the end of an attachment and withheld a clean delivery during outage without consuming quota or storing bytes. It recovered on an exact retry after restarting ClamAV. Production signature updates, inspection limits and deployed enforcement remain open. | [Scanner tests](../../test/document-file-scanner.test.mjs), [real ClamAV lifecycle](../../test/document-scanner-readiness.live.mjs), [configured document runtime tests](../../test/document-access-token-resolver.test.mjs), `ERPNext document scan browser evidence - 261227-utc-215355.json` |
| `quota` | The Firestore emulator exercises concurrent byte and file limits, exact retries, account isolation and encrypted counters. The hosted document runtime refuses to start without the quota reservation adapter. Scoped section uploads check capacity before storage. Both local portals exercised concurrent invoice uploads at quota and an exact retry after gateway restart. A restore from either Firestore snapshot preserves the account quota, exact retries and rejection before storage. Production inventory, configured limits, reconciliation and retention remain open. | [Quota persistence tests](../../test/firestore-document-upload-quota.emulator.mjs), [Section upload tests](../../test/section-document-index.test.mjs), [Quota recovery test](../../test/firestore-document-backup.restore.mjs), `ERPNext upload quota browser evidence - 261227-utc-215900.json` |
| `hosted-document-index-transport` | Hosted document profiles reject direct index routes even when an optional registered feature is absent. The HTTP fixture rejects direct invoice linking, exports and disclosure listing and an attempted invoice upload through the generic artifact endpoint. The encrypted section journey still returns the exact original attachment through a registered submit and result POST under the same hosted route policy. | [Hosted configuration tests](../../test/document-access-token-resolver.test.mjs), [Encrypted section HTTP test](../../test/registered-document-sections.test.mjs) |
| `hosted-storage-readiness` | Test Network and production profiles refuse startup without the scoped readiness probe and close the source on rejection. The configured readiness endpoint returns unavailable when the scanner or storage probe fails and omits backing service diagnostics. Repeat with the approved enrolled source and each live OVH Vault before promotion. | [Configured source and readiness tests](../../test/document-access-token-resolver.test.mjs) |
| `downloads` | Indexed originals carry controlled media and download headers. The tests assert `nosniff` and `no-store` on protected routes. Proxy and browser behavior across all enabled routes needs separate evidence. | [Section download tests](../../test/section-document-index.test.mjs), [invoice file tests](../../test/document-index.test.mjs), Node SDK `test/document-section-route.test.mjs` |
| `portal-browser-headers` | The merged Antifraud Personal and Professional builds send the shared Connect Health content restrictions, MIME sniffing protection and referrer policy. Local Chromium received them on the top-level page and on the document-session service-unavailable response, and blocked embedding from a second origin. The configuration retains the existing sign-in popup policy. Repeat the checks through each hosted origin and its normal authentication path. | Personal `1502aa0` and Professional `3117b36`, each with `src/server/document-portal-headers.test.ts`; [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) |
| `portal` | Portal server tests limit document changes to the intended origin, resolve the current session and provider choices on the server, and project approved fields. The browser runs used laboratory sessions. | Node SDK `test/document-section-route.test.mjs` and `test/standing-invoice-portal-route.test.mjs` |
| `verified-delivery-routing` | One independently verified local supplier credential delivered to two recipients with isolated indexes. Emulator checks denied a spoofed sender, unknown recipient and changed assignment. The same issuer could send to both buyers without a buyer approval step and obtained no read access from its sending credential. Both browsers and ERPNext exercised the scoped delivery and accounting journeys. The protected recipient registry checks exact organization, tenant, current filing assignment and approved operations. Withdrawal during a live lookup denied the filing route and persisted across Firestore clients. The shared deployment profile ran through the normal Gateway source-module entry point with current authority, protected admissions and both portals. Live data-space directory enrollment and delivery admission remain open. | [Addressed invoice intake test](../../test/firestore-addressed-invoice-intake.emulator.mjs), `Verified invoice routing browser evidence - 261228-utc-033554.json` in the local evidence archive |
| `registered-supplier-intake` | The packed Node SDK and local Gateway deliver exact PDF, UBL and receipt originals through signed, encrypted Communications. The result route rejects unsubmitted or altered documents, plaintext from the custody adapter and withdrawn custody. Reopening the Gateway preserves the original receipt without another write. Managed custody and hosted enforcement remain Test Network evidence. | `test/firestore-addressed-invoice-intake.emulator.mjs` |
| `addressed-intake` | The configured Gateway commits the addressed delivery and the exact checkout association in one Vault transaction and rejects conflicting bindings. The local Gateway accepted the existing SDK's invoice attachment only with a matching enrolled sender and recipient. The emulator test checks exact bytes, interrupted indexing and replay, changed payload rejection and withdrawal before persistence. The sandbox checkout receipt case also checks both completed originals, exact redelivery, changed receipt rejection and denial to another organization. Checkout downloads require the two current grants for the same signed invoice and recheck both after reading. The scoped disclosure test covers another installation and withdrawal during retrieval. The buyer index and Node SDK also recovered the exact checkout receipt for an ML-DSA-65 signed PDF and UBL pair through the configured Gateway backed by Firestore emulation. A foreign tenant, a different proof version and a revoked buyer could not recover it. Chromium also downloaded all three exact originals through the Professional portal and denied the copied checkout receipt link in a foreign tenant and after portal session withdrawal. This adds local evidence for V8.2.1 and V8.3.1. For protected links it also covered mapping changes during intake, unknown locators and provider withdrawal after indexing. Both portal journeys denied a delivery when the sender lost the required permission during an inline upload or an ERPNext provider read. Exact retries succeeded after restoration. Deployment-level partner admission and protected transport remain open. | [Addressed invoice intake test](../../test/firestore-addressed-invoice-intake.emulator.mjs), `Addressed invoice delivery authorization browser evidence - 261228-utc-031553.json` in the local evidence archive |
| `storage` | The Firestore tests preserve encrypted, scoped metadata and original references across reconnects. The configured Gateway test checks tenant-level isolation for exact originals, historical index admission and accounting downloads even when two tenants have the same organization reference. An isolated Firestore export and import restored exact uploaded representations. An older snapshot received exact withdrawals from independently retained test records before the Gateway reopened. Both restores preserved authorized originals, refused withdrawn shares and revoked tokens, and maintained installation isolation. The supplier recovery run recovered an exact 2 MiB original and delivery receipt and refused new deliveries from a revoked supplier token from both snapshots after reconciliation. The newer restore also rejected the wrong key. Deployed decision retention, key custody, backup coverage, standing rules and linked providers require separate recovery acceptance. | [Linked original storage](../../test/firestore-linked-document-repository.emulator.mjs), [section storage](../../test/firestore-section-document-index.emulator.mjs), [exact original indexing](../../test/document-index.test.mjs), [recovery test](../../test/firestore-document-backup.restore.mjs) |
| `document-index-profile` | The configured local Personal and Professional Gateways accepted independent records for the same fixture tenant, organization and original through their SOS PostgreSQL Vault scopes, with named Firestore emulator databases for enrollment and jobs. A fresh Gateway and Vault connection recovered the exact records. An unrelated tenant received no entries. Startup denied a different authority database and rejected jobs or settlement storage from another profile. These checks exercise application binding and add to the independent cloud IAM boundaries. The deployed authority and tenant enrollment still require authenticated acceptance. | [Firestore index isolation](../../test/firestore-invoice-index.emulator.mjs), [startup boundary](../../test/document-access-token-resolver.test.mjs) |
| `sealed-original-storage` | The Firestore adapter commits bounded parts and their object record atomically. The adapter test proves a collision publishes no partial object and refuses incomplete or altered parts. Both browser journeys retrieved their exact 700 KiB fixture after Gateway restart, and the backup test recovered a multipart original while preserving access decisions. Deployed store quotas, retention and recovery remain open. | [Object adapter tests](../../test/durable-demo-adapters.test.mjs), [Firestore storage test](../../test/firestore-section-document-index.emulator.mjs), `Maximum invoice storage browser evidence - 261228-utc-034703.json` in the local evidence archive |
| `sections` | The catalog tests check the approved section revision and group rights. A protected organization selection uses a controller decision and revision check. Both local portals denied in-flight listings and refused original downloads from a new Firestore client after withdrawal. Run `261228-utc-153512` also denied catalog discovery when the assignment was withdrawn during policy resolution, withholding section labels and classification IDs in both portals. Section routes deny access after withdrawal before returning protected content. The education booklet and printable annex check the same exact selection and current holder approval. Both portals denied a withdrawn annex selection. Full business taxonomy review needs the original approved source. Both browser portals denied new section originals after policy withdrawal during upload admission or provider fetch and recovered exact originals after explicit reapproval. Configured Firestore storage kept section originals outside the general artifact route. | [Catalog persistence](../../test/firestore-document-section-catalog.emulator.mjs), [section authorization](../../test/section-document-index.test.mjs), `Section filing authorization browser evidence - 261228-utc-030232.json` in the local evidence archive |
| `issuer-proof` | The Gateway checks the supplier proof against exact invoice representations and returns a limited status. When a source enables accounting supplier validation, the signed UBL identifier and scheme must match the verified issuer in the buyer's approved directory. Tests also bind ordered and independent agreement approvals to their selected version. The local agreement publication journey exercised the distinct filing-owner publication scope, denial of a different organization and late withdrawal before addressing the approved roster. Protected Firestore approval rows bind the exact publisher assignment and agreement version, preserve withdrawals after restart and reject stale retries. The Firestore publication adapter verifies the approval revision in the same transaction that addresses the roster. Revocation committed before that write leaves all recipient inboxes empty for the attempted publication. An indexed agreement source uses the runtime section index. Both local portal journeys denied signing preparation when the filing owner lost permission to read the section. The Firestore emulator confirms protected supplier approvals, buyer and issuer isolation, and withdrawal during a live directory check. The ICA client verifies the expected domain, jurisdiction, sector, network, DID and identifier, requires current evidence, and confirms that the enrolled binding did not change during HTTPS lookup. Production directory enrollment, signer custody and offline trust snapshots require environment evidence. | [Invoice proof tests](../../test/invoice-proof-verification.test.mjs), [accounting supplier and fulfillment tests](../../test/fulfilled-invoice-verification.test.mjs), [protected supplier approval test](../../test/firestore-accounting-supplier-admissions.emulator.mjs), [ICA supplier lookup tests](../../test/ica-accounting-supplier-verifier.test.mjs), [agreement approval tests](../../test/agreement-proof-manager.test.mjs), [durable agreement proof](../../test/firestore-agreement-proofs.emulator.mjs), [protected publication approval](../../test/firestore-agreement-publication-authorizations.emulator.mjs) |
| `registered-fulfillment` | Both local portal browsers used the packed SDK and a separately scoped PostgreSQL Vault for each configured Gateway profile. Registered encrypted POST over HTTPS handled issuance, exact preview and signing. The tests rejected direct Gateway operations and the supplier's attempt to open the receiver's review, recognized an exact replay and read the persisted acceptance through the invoice policy after restart. This adds local ASVS evidence for role enforcement and protected persistence. Deployed order authority and portal enrollment remain open. | [Browser fulfillment journey](../../test/helpers/fulfillment-portal-browser.mjs), [configured fulfillment test](../../test/firestore-invoice-index.emulator.mjs) |
| `registered-agreements` | Browser runs for both portal applications used registered encrypted POST over HTTPS for invitation publication, addressed review, explicit approval and exact file downloads. The ordered case refused an early countersignature. Withdrawal closed access to an already copied offline download address. Both detached signatures remained in the PostgreSQL Vault across restart. This is local evidence with synthetic publisher, signer and trust authorities. | [Browser agreement journey](../../test/helpers/agreement-portal-browser.mjs), [configured agreement test](../../test/firestore-invoice-index.emulator.mjs) |
| `booklets` | The export checks the holder and the exact selection and rechecks access before release. The persisted booklet lab exercised both browsers and separate offline verification. Run `261228-utc-060606` also withheld a collection entry before trusted issuer-proof and holder verification, and revalidated a historical filing before listing it. A hosted Gateway refuses incomplete registered booklet transport. Both local portal browsers using the published SDK 0.16.0 recovered the exact JSON package and the A4 and US Letter annexes using only encrypted Gateway POSTs, and denied foreign and withdrawn sessions. Physical paper, Expo builds and live trust remain separate checks. | [Registered HTTPS and browser tests](../../test/firestore-invoice-communication-http.emulator.mjs), [Booklet export tests](../../test/education-booklet-export.test.mjs), [education booklet acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md#education-booklet-verification) |
| `invoice-issuer-key-lifecycle` | The invoice proof tests distinguish active issuance from historical verification and withhold new offline packages after a withdrawal. Firestore emulator tests confirm encrypted scope, concurrent revision handling, current directory checks, and a revocation during lookup that survives reopening. The composed Personal index verifies a canonical ML-DSA-65 proof over its protected PDF and UBL after key rotation, denies issuer trust in Professional, and withholds verification after the historical key is withdrawn. Review deployed issuer enrollment, rotation and revocation with the target directory and status authority. | [Invoice proof tests](../../test/invoice-proof-verification.test.mjs), [protected issuer registry test](../../test/firestore-invoice-issuer-trust.emulator.mjs), [composed index test](../../test/firestore-invoice-index.emulator.mjs) |
| `invoice-issuance-approval` | The Firestore emulator preserved a supplier decision across independent clients. The Gateway withheld signing from a different assignment, after approval expiry and after withdrawal during the live authority check. It accepted the same ML-DSA-65 proof twice for the exact PDF and XML, kept the committed proof after withdrawal and isolated the buyer's proof storage. Registered HTTPS issuance and the Node SDK candidate also verified version-pinned chunks and withheld previously sealed replies after approval withdrawal. This is local access-control and protected-persistence evidence with synthetic signing authority and originals. The Professional delivery integration and deployed approval authority need their own evidence. | [Invoice issuance approval emulator test](../../test/firestore-invoice-issuance-approvals.emulator.mjs), [Registered invoice communications emulator test](../../test/firestore-invoice-communication-http.emulator.mjs) |
| `named-invoice-issuance` | A clinic assignment reviews the canonical invoice and registers its detached proof through encrypted POST on the named Personal runtime. The approval and exact signed PDF and UBL bindings persist across Firestore clients. Exact replay preserves the proof. Withdrawal stops further signing and leaves the issued proof readable. Managed signing and hosted enforcement still need Test Network evidence. | `test/firestore-invoice-index.emulator.mjs` |
| `invoice-settlement` | Local Gateway tests exercise signed access-token scope intersection, verification of the clinic-signed PDF against the exact adjudication, reconciliation of its signed UBL payable amount and currency before reaching the receipt provider, persisted holder and professional token admission, cross-tenant denial with a matching organization reference, separate disclosure and token revocation, issuer withdrawal before a provider read, withdrawal during a provider read, private responses and concurrent encrypted receipt readback. This provides partial evidence for ASVS 5.0.0 V8.2.1, V8.2.2, V8.3.1 and V8.4.1. The composition with published Antifraud Node SDK 0.11.0 exercised both real local portals in Chromium and the Professional receipt worker through registered encrypted POST. It verified exact receipt readback across a fresh worker and denial after withdrawal. Payment provider enrollment and deployed portal and revocation evidence remain open. | [Settlement emulator test](../../test/firestore-invoice-settlement.emulator.mjs), [OWASP ASVS authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md) |
| `named-settlement-profile` | The configured local Personal runtime on the SOS PostgreSQL Vault records both transfers against the exact signed invoice through registered encrypted POST. A new runtime and Firestore client recover the balance. An altered invoice version, the other profile and an unavailable payer withhold the result. Direct HTTP settlement routes are disabled. Managed receipt providers and the deployed authority still need Test Network evidence. | `test/firestore-invoice-index.emulator.mjs` |
| `settlement-receipt-binding` | The Vault and Firestore settlement transactions bind a provider-qualified receipt to one exact invoice version and adjudication within the owner index. The emulator rejects reusing it against a second invoice, including when a provider reports the other invoice and after recovering bindings from existing history. Two writers competing for a fresh receipt commit one transfer. | [Settlement emulator test](../../test/firestore-invoice-settlement.emulator.mjs) |
| `employment-offline-evidence` | An export reads only an issued proof under the current holder and device binding, verifies status with a separately pinned key and checks the exact approval before release. Local tests reject foreign wallets, unrelated status keys, expired snapshots and approval changes during signing. The shared Vault adapters reopen the proof without the employer signing service. A separate network-denied process verifies both rasterized QR faces and rejects a missing face. The local HTTPS exchange requires a registered device and active scoped token, rejects client-supplied holder bindings, and rechecks the approved revision for cached results and chunks. Portal enrollment, wallet UI delivery and deployed custody still require acceptance. | [Employment issuance tests](../../test/reviewed-employment-issuance.test.mjs), [Vault and printed-proof gate](../../test/vault-reviewed-employment.integration.mjs) |
| `offline-cold-start` | Fresh verifier processes ran with network access denied. For each of A4 and US Letter, the exact candidate verifier accepted two invoices, two agreements and two education booklets using QR pairs decoded from new PDF exports and independently provisioned trust. Expired snapshots, changed originals and mismatched codes were refused. Native paper-camera evidence and deployed trust provisioning remain open. | [Cold-start verifier](../../examples/offline/README.md), run `261228-utc-150452` in the local evidence archive |
| `invoice-offline-status` | The offline status authority verifies detached results from its managed signer and checks current issuer policy and receiving authority after signing. Tests exercise a withheld snapshot after in-flight policy or entitlement changes, expiry, scope mismatch and wrong signer. Deployed signer custody, policy enrolment and mobile trust freshness require environment evidence. | [Offline status authority tests](../../test/invoice-offline-status-authority.test.mjs) |
| `invoice-status-signer-custody` | A real local OpenBao Transit key signs both invoice status profiles, including a large acceptance snapshot. The scoped token is denied metadata and key export and cannot sign with an unrelated key. The Gateway can verify the returned proof independently. The deployment's TLS, signing credential source and protected public-key pin require Test Network evidence. | [OpenBao live gate](../../test/openbao-offline-invoice-signer.live.mjs) |
| `printable-invoice-annex` | The printable annex shares the same protected offline export entry point and current privileges. It returns a PDF of detached proofs with private cache controls. The authorization tests cover another tenant, invalid format parameters and a permission withdrawn during export. | [Invoice export tests](../../test/invoice-proof-verification.test.mjs) |
| `accounting` | Both browser portals and a real local ERPNext installation exercised separately authorized originals, fulfillment acceptance, one draft after concurrent import, and loss of access after withdrawal. The shared authorization paths use laboratory enrollments. A later ERPNext sandbox run blocked attachment to a draft with a changed line and the same total, then recovered the same draft after correction. The local HTTPS run added the authorized UBL and read back both exact private originals. ERPNext denied both files to the unassigned role. | [Destination readback tests](../../examples/erpnext/test_gudi_erpnext_import.py), `ERPNext configured invoice authority browser evidence - 261227-utc-214407.json` in the local evidence archive, [accounting verification contract](../DOCUMENT_PRODUCT_ACCEPTANCE.md#accounting-verification-before-draft-import), `ERPNext private PDF and UBL evidence - 261228-utc-003636.json` |
| `supplier-delivery-transport` | An isolated Node SDK test negotiated TLS 1.3 with the configured test CA and rejected an untrusted issuer and a hostname mismatch before sending HTTP. Authenticated invoice delivery stopped at an HTTP redirect. The SDK suite rejects oversized or malformed success receipts before recording continuity. This provides additional local client evidence for ASVS 5.0.0 V12.3.2. Partner endpoint configuration, trusted roots and deployed egress remain open. | Node SDK `test/didcomm-document-transport.test.mjs`, `transport-tls.log` in the ERPNext issued invoice sender evidence run `261228-utc-053241`. [OWASP secure communication requirements](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md) |
| `paid-licence-accounting-process` | A newly paid Stripe Sandbox order reached the ERPNext executable selected by the CH Professional browser runner. The enrolled installation recovered all three exact private originals through encrypted HTTPS and returned the same draft on replay. The second installation received no readback. After UBL grant revocation, the approved installation could no longer import the invoice. An independent Vault reader confirmed the UBL revocation and the separate active PDF grant. The test accounting process mounted only the seal and verify operations on an owner-only socket. Deployed accounting custody and the purchase starting in the CH Professional browser remain separate checks. | [Paid licence acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md#professional-licence-purchase-and-accounting-retrieval) and [process isolation tests](../../test/professional-licence-authority-process.test.mjs) |
| `paid-licence-buyer-staff` | A separately enrolled buyer employee recovered the exact PDF, UBL and Sandbox payment receipt of the newly filed paid version through encrypted HTTPS. The employee used distinct signing and encryption custody and a read-only organization assignment. Revoking the employee assignment blocked subsequent access and preserved the independent ERPNext authorization. The foreign organization was denied. | [Paid licence acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md#professional-licence-purchase-and-accounting-retrieval) |
| `named-accounting-grants` | The local ERPNext worker used the SOS PostgreSQL Vault originals, proof and grants through encrypted HTTPS, verified the exact bytes of three private draft attachments and rejected a withdrawn grant on retry. The configured local runtime admits two independent synthetic accounting installations and persists grants through the SOS PostgreSQL Vault. Only the grantee downloads the exact protected PDF and UBL. The same encrypted request recovers the same grant. After revocation and Gateway restart, the affected original is withheld and a separately granted original remains available. The direct grant routes are disabled. This run uses the Gateway accounting contract and a Firestore emulator. | `test/firestore-invoice-index.emulator.mjs` |
| `accounting-transport` | Loopback HTTP tests exercised the ERPNext destination's exact resource scope, redirect refusal before a second origin received a request, limits for JSON and PDF reads, and suppression of ERP diagnostics. Live local ERPNext confirmed authorized draft and private attachment readback and denied the separate unassigned worker. The accounting worker rechecks the verified invoice pair before each destination write and the worker test confirms that a withdrawn grant stops attachments after a draft is opened. A real local ERPNext repeat readback also withheld the draft reference when the UBL grant was withdrawn after the original source snapshot. The configuration-only CLI run confirmed an unpaid local ERPNext draft from each portal and found zero eligible pairs after withdrawal using the same credentials. Review deployed TLS, egress, credential provisioning and role mapping in the target environment. | [ERPNext transport tests](../../examples/erpnext/test_gudi_erpnext_transport.py), [worker authorization test](../../test/erpnext-accounting-worker.test.mjs), `ERPNext automatic discovery browser evidence - 261228-utc-025421.json` in the local evidence archive |
| `accounting-draft-state` | The ERPNext importer fixes draft and unpaid status and verifies the saved flags before attaching the originals. The local HTTPS run created a synthetic draft, recovered it on retry and refused lifecycle or payment controls before making ERP calls. Deployed role privileges and the separate operator workflow still require evidence. | [Draft importer tests](../../examples/erpnext/test_gudi_erpnext_import.py), `ERPNext draft-only import evidence - 261228-utc-004026.json` in the local evidence archive |
| `accounting-tls` | The ERPNext connector requires TLS 1.2 or higher and verifies the certificate and hostname against the installation's trust policy. A local private CA and TLS 1.3 proxy in front of the real ERPNext sandbox returned both existing drafts and exact private PDFs. An untrusted certificate and a hostname mismatch stopped before ERPNext request handling, and ERPNext denied the unassigned accounting role. Evidence covers only the connector-to-proxy hop in the local lab. | [ERPNext TLS tests](../../examples/erpnext/test_gudi_erpnext_transport.py), `ERPNext private CA transport evidence - 261228-utc-003326.json` in the local evidence archive |
| `audit` | The ERP workload run recorded discover, verify and download operations and checked the encrypted Firestore representation. Authorization-denial fixtures produced redacted Gateway events. Completed addressed deliveries persist protected evidence of the sender service, filing account and assignment with the receipt. A retry preserves that evidence and a delivery blocked before completion has no completion record. The supplier response omits the internal assignment. Run `261228-utc-050413` verified six encrypted completion records and exact scoped readback after restart. Coverage for other actors, operational log access, forwarding, retention and alerting remains open. | [Workload audit adapter](../../src/firestore-invoice-workload-audit.ts), `ERPNext configured invoice authority browser evidence - 261227-utc-214407.json` |
| `dependencies` | In run `261228-utc-150759`, the registry reported zero advisories for the six production lockfiles reviewed. A separate scan of the actual installed candidate graphs located three moderate advisories in the Gateway's transitive Google transport dependencies. The Gateway now preserves the versions already selected by its audited lockfile. The corrected Gateway candidate and both portal candidates had zero matching advisories in the installed production graphs. After pinning the published Antifraud Node SDK 0.11.0, `npm audit --omit=dev` reported zero advisories for the Antifraud Gateway lockfile on 2026-12-29. Repeat against the other finalized graphs and the deployed images. | [Glob advisory](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4), [first Minimatch advisory](https://github.com/advisories/GHSA-g3hv-75wg-m249), [second Minimatch advisory](https://github.com/advisories/GHSA-c859-jr93-m5j4) |

The portal session checks add local evidence for trusted backend verification
and exact sign-out invalidation under V7.2.1 and V7.4.1. The hosted cookie
and provider checks remain attached to the same existing records.
[OWASP ASVS 5.0.0 session management](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)

The local ERPNext run used Gateway commit `69f1ddd`. The browser proof
used package candidates and synthetic enrollment with protected Firestore
emulation. The evidence archive records the exact commits for the tested
portals, SDK and components. Earlier section, agreement and education
results remain independent evidence for the versions that ran them.

## Applying the new local evidence

The configured document Gateway admitted encrypted invoice jobs through
the host-scoped SOS PostgreSQL Vault. Independent clients reached one
admission, fenced the expired worker lease and recovered the same reply
until its expiry. Another host and another assignment could not recover
the job. Completion cleared the encrypted upload parts in the same Vault
transaction. The former direct Firestore job collection remained empty.
This extends local evidence for authorization and expiry at the storage
boundary under ASVS 5.0.0 V8.2.2 and V8.3.1. The local PostgreSQL
maintenance pass physically removed only tagged, expired queue groups
under the selected host and section. A new Gateway also cleaned up an
expired group at startup. The deployed retention, database identity and
storage configuration remain to be verified.
[Configured profile composition](../../test/firestore-invoice-index.emulator.mjs)

The fresh paid licence composition at Antifraud Gateway `7ac571e` and the
emergency recovery composition at `60fa4b3` provide partial evidence for
V2.2.3 and V2.3.1. Each exercises context validation and the order of the
steps across authorities. Replay demonstrates recovery from interruption.
The tests do not establish a global atomic transaction across the payment,
clinical, ledger and storage services. [OWASP ASVS 5.0.0 V2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)

The admitted Communication invoice worker also exercises current assignment
and exact-version checks for `v5.0.0-8.3.2`. With the packed encrypted-message
reader and a signed manifest, the local test returns both original references
to the assigned buyer and withholds the batch result after a tenant mismatch,
a different manifest version or an in-flight replacement of the assignment.
This result covers the internal execution step.
[Invoice worker test](../../test/invoice-proof-verification.test.mjs)

The opt-in HTTPS and Firestore composition adds partial local evidence for
the encrypted submission and reply boundary. Two exact submissions
produced one committed reply, which a restarted HTTP handler recovered
only for the same request and current enrollment. It withheld the reply
when the permitted checkout receipt changed and when access was withdrawn
during reply sealing. Hosted client enrollment and the deployed access path
still require separate evidence. [HTTPS Communication test](../../test/firestore-invoice-communication-http.emulator.mjs)

The proof annex exercises exact invoice authorization and the protected
download path. The Gateway and portal checks cover controlled download
names, no-store, an unauthorized buyer, withdrawn access and a changed
original. These observations support the relevant file, authorization and
browser cache requirements only for the tested routes. Deployed CDN behavior and physical camera verification require separate
evidence.

The invoice issuer registry exercises rotation from a signing key to a
historical verification key and permanent withdrawal of that earlier
key. The offline status service denies a new snapshot when the signer,
policy or enrolled party changes during issuance. The OpenBao lab used
a separate signing service and a credential limited to the configured
sign path. Its denial checks covered key administration, export and an
unrelated key. These results apply to invoice status signing and its
local trust lifecycle. Other signing operations, data-encryption key
changes, secret stores and the deployed identity boundary retain their
own review.

### Issued invoice delivery and payment receipts

The focused addressed delivery run used Node.js 26.15.1, the Gateway
candidate at `2bc108e` and the Node SDK pair-delivery source merged at
`c75390a`. Through a loopback Gateway backed by the Firestore emulator, a
synthetic seller sent both invoice originals. A deliberately interrupted
UBL delivery left the PDF receipt recoverable. The repeat returned stable
receipts, the buyer retrieved the exact original PDF and UBL, and a different
buyer received `404` for each document. This provides partial evidence for
`v5.0.0-8.2.2` and `v5.0.0-8.4.1` at the addressed intake and retrieval
boundary. The test did not enroll a real seller or validate a production
network transport. See the [pair delivery contract tests](https://github.com/antifraudservices/antifraud-sdk-node-ts/blob/c75390a/test/issued-invoice-pair-delivery.test.mjs)
and the [local Gateway intake harness](../../test/firestore-addressed-invoice-intake.emulator.mjs).

The Gateway's [issuance receipt test](../../test/invoice-issuing.test.mjs)
withholds a positive receipt when issuer authority changes during readback
or disclosure synchronization. Authorized retries can recover the committed
proof. This is partial operation-level authorization evidence under
`v5.0.0-8.3.2`. SOS purchase confirmation and seller proof registration
retain separate acceptance records. In Test Network, repeat the withdrawal
cases using the actual admitted seller, buyer, accounting installation and
signature provider before closing those controls.

The settlement emulator also exercises final allocations where only the owner
or only the insurer owes the clinic. A receipt from a payer with zero
allocated responsibility conflicts without changing the ledger. When the final
allocation is unavailable, the local API withholds settlement data and
continues to verify document access independently. See the
[settlement emulator test](../../test/firestore-invoice-settlement.emulator.mjs).
The same local test verifies operation-level portal session checks. It
revokes the professional session during original retrieval while retaining
the role, installation and disclosure, and denies later downloads. Loss
of the holder session denies original and settlement reads. These are
partial controls V8.3.1 and V8.3.2. A local HTTPS portal adapter using the
packed SOS and Antifraud SDKs also withheld the PDF and derived FHIR
export after session loss. The deployed portal authorities still need
verification. [OWASP ASVS authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)

The Antifraud Node SDK 0.7.0 package candidate also ran with the Personal
portal in Chromium over local HTTPS. The holder opened a signed invoice
from the list, downloaded the exact PDF and saw the confirmed reimbursement
after refresh. The list withheld unsigned entries. A separately authorized
foreign index returned no copy. Withdrawing the holder session denied a
fresh list and settlement read. Separate local Personal and Professional
API calls through the packed SDK withheld a wrong version and a foreign
token, and returned the authorized amounts without internal receipt or
adjudication references. The runtime used the real Gateway and Firestore
emulator with synthetic admissions and provider results.

This adds local evidence for ASVS 5.0.0 controls V8.2.1, V8.2.2, V8.2.3,
V8.3.1, V8.3.2 and V8.4.1 on those invoice operations. The settlement
persistence test checks the stored envelope and rejects visible business
fields or document values encoded as plaintext. Hosted identity, payer
enrollment, release-specific role checks and a complete browser journey
in the deployed Professional portal remain acceptance items.
[Settlement emulator test](../../test/firestore-invoice-settlement.emulator.mjs) ·
[OWASP ASVS authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)

### Connect Health invoice export boundary

On 2 January 2027 UTC, the two local Next.js BFF handlers from Connect Health
Personal `431f114` and Professional `8524c534` used the packed SOS Node SDK
change merged at `1f61fd1`, the Antifraud Node SDK 0.16.0 candidate from
`cda0114`, and FHIR Data Utils 0.8.9. The Gateway at `59e5642` served a
synthetic clinic invoice against the local Firestore emulator. The download
trace for document and disclosure operations contained only encrypted
Communication submission and result POSTs. Each handler returned the exact
PDF and linked unsigned FHIR R4 and R5 representations. An incorrect
version and withdrawal of the relevant session or disclosure withheld the
associated access. With the custody callback missing, both configured BFFs
returned a private 503 for PDF and FHIR before any Gateway read.

This is partial local evidence for V8.2.2, V8.3.1 and V8.3.2. The run
invoked the actual BFF handlers and used synthetic sessions. Hosted
authentication, deployment configuration and authorization from the live
portals remain pending.
The SDK authorization regression is in
`tests/authorized-invoice-documents.test.mjs` at the cited SDK revision.
[Settlement emulator test](../../test/firestore-invoice-settlement.emulator.mjs)

### Payer decision bound to the original invoice

The Firestore emulator journey also requests a different invoice version
with a currently valid clinic receipt reference. The Gateway denies both the
versioned read and the write before any receipt provider lookup. A reopened
authorized settlement has no new receipt. The same version-aware endpoint
records and reads back the exact authorized reimbursement. This adds local
operation-level coverage for ASVS 5.0.0 V8.2.2 and V8.3.1.

The composed local run submitted a synthetic billing Claim, read the
correlated versioned payer decision and used those amounts for one signed
invoice. The normal clinic worker read the exact originals from a synthetic
EHR, delivered them to the holder index and registered a clinic proof with
the governed signing route. A wrong clinical subject with the same billing
recipient produced no index entry or proof for that invoice. Exact redelivery
preserved the two delivery receipts and the registered proof. The health
portal handlers used independent holder and professional sessions and read
the same confirmed reimbursement. They retrieved the exact PDF and emitted unsigned
R4 and R5 views linked to it. During payer outage the holder retained the PDF
and derived view. Withdrawing the professional disclosure blocked both
document representations while the separate finance grant still served
the balance. Closing each portal session then withheld its reads. These
checks extend local evidence for V8.2.2 and V8.3.1 to the portal handlers.
[Healthcare portal acceptance fixture](../../test/helpers/health-portal-invoice.mjs)

The health Node SDK regression `tests/payer-claim-submission.test.mjs` at
revision `d1a431c` exercised conditional creation of an encounter-bound R4
Claim over HTTP against a synthetic payer. An exact retry
after a lost reply recovered one payer Claim. The SDK rejected a mismatched
encounter or insurer before sending and withheld confirmation when the
returned Claim differed or billing authority was withdrawn in flight.
The same test separately retrieved the final ClaimResponse once the payer
published it. These checks give local SDK evidence for V8.2.2 and V8.3.1.
The billing authority, payer enrollment and composition with encounter close,
signed invoice delivery and receipt settlement still require acceptance.
[FHIR R4 conditional create](https://hl7.org/fhir/R4/http.html#ccreate)

On 2026-12-29 the local settlement API at Gateway revision `9b57afc`
read versioned decisions from a synthetic payer over HTTP. The test used
health Node SDK revision `bd65ce6` and the FHIR Data Utils `0.8.8` candidate.
The server compared the enrolled insurer and the billing authority's
approved tenant, recipient, clinic, invoice reference, signed manifest
and PDF before reading the decision. The SDK regression test withheld
settlement for another invoice with the same total and for a different
insurer. The composed Gateway run reconciled direct payment and owner
reimbursement, including allocations entirely to one party. A response
issued for prior authorization and a payer HTTP 503 both withheld
settlement. The authorized holder still retrieved the exact PDF during
the outage.

This provides additional local evidence for ASVS 5.0.0 V8.2.2, V8.3.1
and V8.4.1 at the billing authority and Gateway boundaries. Test Network
acceptance requires the deployed authority to resolve these bindings
independently and repeat the denial and outage checks with its enrolled
payer. The upstream regression is `tests/payer-invoice-settlement.test.mjs`
at revision `bd65ce6`.
[Gateway settlement harness](../../test/firestore-invoice-settlement.emulator.mjs) ·
[OWASP ASVS authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)

The configured encrypted invoice verification run also exercises ASVS 5.0.0
V8.2.2 and V8.3.1 at the Gateway operation boundary. A signed source token
with the wrong client, missing read scope or a withdrawn assignment cannot
reach registered custody. The real local HTTPS and Firestore composition
denies a foreign tenant and withholds a committed reply after revocation.
The evidence covers the configured source runtime with synthetic
enrollment. Hosted custody and enrollment still require their own
acceptance. See the
[configured source tests](../../test/document-access-token-resolver.test.mjs)
and the [encrypted HTTPS composition](../../test/firestore-invoice-communication-http.emulator.mjs).

The indexed original download extends that local ASVS 5.0.0 V8.2.2 and
V8.3.1 evidence to the byte retrieval itself. The Gateway checks current
authority for each encrypted attachment. The SDK binds each fragment to
the exact manifest, representation, offset and content identifier.
During the composed HTTPS run the buyer lost permission after the first
PDF fragment. The BFF withheld the entire PDF. The same run reassembled
an authorized multi-part PDF and recovered the exact UBL and checkout
receipt. The retained proof and exact downloaded bytes were checked
before an authorized PDF or derived FHIR view was returned.

The delegated run extends local V8.2.2 and V8.3.1 evidence to the
professional BFF and the accounting installation. One registered
professional grant permits only its exact clinical invoice. The
installation reads the PDF, UBL and related checkout receipt through
encrypted Communications and recovers them from the private ERPNext draft. Another
installation sees no grants. Withdrawal of the UBL grant removes the
receipt and prevents repeat confirmation. The run checks the grants
from the document authority in Firestore and the private files from
ERPNext independently. It uses synthetic admissions and no hosted
provider or ledger.

Registered index proof discovery applies the same source assignment and issuer
checks as exact-version verification. The HTTPS and Firestore composition checks
foreign-organization denial and withholds a cached discovery reply when the
verified checkout receipt binding changes. File reads still require the exact
manifest version. This evidence applies to ASVS 5.0.0 V8.2.2 and V8.3.1. See the
[HTTPS and Firestore test](../../test/firestore-invoice-communication-http.emulator.mjs).

Registered invoice index paging uses current workforce authority and enrolled
custody for both encrypted POSTs. The local HTTPS and Firestore test exercised
the reusable BFF and SDK, denied the direct list GET on the paging profile,
and rejected a foreign tenant and a withdrawn assignment. The SDK BFF test
also withdrew the portal session during the reply and withheld the page.
Both actual Antifraud portals repeated the index, proof and exact file download
in Chromium. The Gateway saw only registered POSTs. A foreign session saw no
matching index entry, and a withdrawn session lost index and receipt access.
This adds local evidence for ASVS 5.0.0 V8.2.2 and V8.3.1.
[Registered invoice HTTPS composition](../../test/firestore-invoice-communication-http.emulator.mjs)

The registered manual upload composition filed a 2 MiB invoice PDF through
real HTTPS and the Firestore Communication job store. It confirmed the exact
tenant-scoped original, replayed the request without a duplicate write, and
denied a foreign tenant, a source without the write scope, and the withdrawn
writer. The configured Gateway denied direct invoice upload on the registered
profile. Both real portals exercised the same upload operation in Chromium
with one PDF and one XML per portal. The stored bytes matched, each holder's
index contained its originals, and the foreign index contained none of them.
This adds local evidence for ASVS 5.0.0 V8.2.2 and V8.3.1.
[Registered invoice HTTPS composition](../../test/firestore-invoice-communication-http.emulator.mjs)

The indexed-original download requires the current source read authority.
In Chromium, both holder sessions downloaded the exact newly filed PDF and
XML through registered POSTs. Foreign sessions were denied on known document
references and session withdrawal denied existing download links. The SDK
withheld the whole response after a corrupted or denied later chunk. This
adds local evidence for ASVS 5.0.0 V8.2.2 and V8.3.1.
[Registered invoice HTTPS composition](../../test/firestore-invoice-communication-http.emulator.mjs)

The registered provider-link composition checked the current provider
connection, rejected changed bytes between preview and registration, and
denied retrieval of the saved response after provider access was withdrawn.
Both real portals filed and downloaded an exact linked invoice in Chromium
through registered POSTs using a synthetic provider. This adds local
evidence for ASVS 5.0.0 V8.2.2 and V8.3.1.
[Registered invoice HTTPS composition](../../test/firestore-invoice-communication-http.emulator.mjs)

The registered invoice-grant composition issued, listed and revoked an
exact invoice grant over encrypted HTTPS. A foreign tenant with the
management scopes was denied. A registered recipient recovered proof before
withdrawal, then lost access to the same sealed result as soon as the owner
revoked the grant. The owner could repeat the withdrawal safely. The live
Firestore emulator also converged on one grant when two clients recovered
the same operation, and retained its revoked state on a later retry. This
adds local evidence for ASVS 5.0.0 V8.2.2 and V8.3.1.
[Registered invoice HTTPS composition](../../test/firestore-invoice-communication-http.emulator.mjs)
[Protected disclosure persistence](../../test/firestore-document-disclosures.emulator.mjs)

The registered Chromium runs exercised the real Antifraud Personal and
Professional BFFs, then matched the downloaded PDF, UBL and receipt to the
stored bytes. A foreign tenant and a withdrawn BFF session could not reuse
the checkout download. Proof and file exchanges used only encrypted POST
between each BFF and the configured local Gateway. This extends the local
evidence for V8.2.2 and V8.3.1 to the browser path. The session and custody
admissions were synthetic. [Browser composition](../../test/firestore-invoice-communication-http.emulator.mjs)

The December 30 UTC paid-invoice recheck used the retained Stripe Sandbox
collection and the current SDK candidate. The real ERPNext installation
recovered one CAD 2.50 draft and the same three private attachments on
retry. The Gateway denied another installation and withheld the checkout
receipt and another import after the UBL grant was revoked. The current
emergency composition also requires independent registered recipient custody
for the Professional worker's readback of the issued originals. Withdrawing
that custody withholds confirmation of delivery until access is restored.
These checks add local evidence for ASVS 5.0.0 V8.2.2 and V8.3.1.
[Registered HTTPS and ERPNext](../../test/firestore-invoice-communication-http.emulator.mjs)
[Registered emergency settlement](../../test/firestore-invoice-settlement.emulator.mjs)

Production dependency audits of the current Antifraud Gateway and Node SDK
lockfiles reported zero advisories at the time of this run. The portal
registry pins and deployed images need their own audit.

The local PostgreSQL repeat exercised the clinical delivery, detached
proof, accounting disclosures and settlement through the SOS Vault. It
recovered the exact signed original and unsigned FHIR projections through
both CH portal handlers. A protected file read interrupted by withdrawal
returned no original. The holder retained access during payer outage.
[Vault settlement composition](../../test/firestore-invoice-settlement.emulator.mjs)

The human emergency matrix exercised four independent clinical and payer
bindings using the real Professional worker and the configured local
Gateway. Each case withheld submission until its Encounter was final,
then reused its own recorded Claim on retry. Different invoice versions,
a withdrawn subject authorization and unavailable payer data withheld
settlement without granting extra access to the original. The exact
reimbursement invoice and its projections were checked through both Connect
Health handlers. The registered composition traced the exact PDF and FHIR
projection reads through encrypted POST. It denied direct verification GET
and withheld the signed original and the linked projection after the delegated
grant was withdrawn. The separately authorized settlement summary and the
holder's own original remained available. This adds local evidence for
V8.2.2 and V8.3.1 with synthetic payer and credential authorities.
[Human adjudication matrix](../../test/firestore-invoice-settlement.emulator.mjs)

The Personal browser run went through the actual invoice page and BFF over
local HTTPS. It checked the exact PDF and the unsigned R4 and R5 downloads,
withheld the balance during payer outage, and denied invoice and balance
access to a different session and to the holder after session withdrawal.
The Gateway trace confirmed encrypted POST for invoice evidence. This adds
local browser evidence for the same authorization controls with a synthetic
session authority.
The Professional browser case uses the same protected data and a separate
delegated installation. Withdrawing the indexed holder's grant blocks all
three document requests while the authorized settlement remains readable.
Withdrawing the Professional session also denies the settlement. This adds
local evidence for V8.2.2 and V8.3.1 on browser requests to the Professional
invoice BFF.
[Browser composition](../../test/helpers/health-invoice-browser.mjs)

The registered settlement read requires its own OAuth scope, current workforce
authority and enrolled custody. The Firestore emulator composition exercised
the holder and billing assignment with signed encrypted requests, denied
direct GET, a foreign tenant, a document-only actor and an incorrect version,
and withheld an already sealed reply after payer outage or custody withdrawal.
The reply omitted receipt identities and the adjudication reference. This adds
local Gateway evidence for ASVS 5.0.0 V8.2.1, V8.2.2, V8.3.1 and V8.4.1.
[Registered settlement composition](../../test/firestore-invoice-settlement.emulator.mjs)

Registered reimbursement recording uses a dedicated recording scope. The
local composition denied a balance-only actor and a wrong signed version
before provider read. Concurrent exact retries committed one receipt.
The result endpoint confirmed the existing protected record and withheld
the response after provider substitution or enrollment withdrawal. This
adds local ASVS 5.0.0 V8.2.2 and V8.3.1 evidence for the registered
recording boundary.
[Registered receipt composition](../../test/firestore-invoice-settlement.emulator.mjs)

The hosted startup contract rejects a settlement adapter unless both the
registered read and receipt recording operations are configured. Startup
tests cover missing and one-sided enrollment and confirm that the settlement
storage stays unopened. [Configured runtime](../../test/document-access-token-resolver.test.mjs)

The macOS verifier also tested the image-input path with networking denied.
It verified the same authorized proof packages from rasterized A4 and US
Letter annexes at 203 and 300 dpi. Missing, repeated and cross-document faces
could not satisfy verification. The command exposed only the result after
checking the exact original and independently provisioned trust. This is
local offline evidence. Physical print and native phone capture still require
their own acceptance. [Face-image acceptance](../../test/offline-printed-faces.live.mjs)

The document startup contract accepts durable job, settlement and offline
export operations supplied by the configured storage adapter. A named
document runtime checks the adapter's database and host scope at startup.
Local emulator coverage exercises protected restart readback, source
isolation and withdrawal across those operations for ASVS 5.0.0 V8.2.2 and
V8.3.1. [Configured runtime](../../test/document-access-token-resolver.test.mjs),
[storage scope](../../test/firestore-invoice-index.emulator.mjs) and
[encrypted transport](../../test/firestore-invoice-communication-http.emulator.mjs).

The agreement proof repository in the configured document source uses the
same scoped Vault. The PostgreSQL integration test confirmed that concurrent
writers cannot replace a proof at a committed position. A fresh pool read
back the exact sequence, and the same version returned no proofs from a
different host scope. The Firestore emulator separately confirmed readback
using the existing adapter. [Vault proof persistence](../../test/vault-agreement-proofs.integration.mjs)

The configured Gateway journey then used the published SDK with both SOS
Vault adapters to verify detached ML-DSA-65 signatures. It confirmed exact
proof readback and replay, denial across profiles, and denial after assignment
withdrawal. The two local runs covered storage and authorization through the
existing agreement endpoints. [Configured agreement journey](../../test/firestore-invoice-index.emulator.mjs)

The registered signing profile verifies the same detached proofs through
encrypted Communication. The local PostgreSQL run used the packed SDK
candidate and the shared BFF handler to review the exact original and
submit the signature. The Gateway denied direct signing requests, wrong
profile and withdrawn assignments. The result lookup confirms committed
proofs under current enrollment without opening a write path.
[Registered signing journey](../../test/firestore-invoice-index.emulator.mjs)

Registered invitation publication uses the filing owner's current approval.
The local run used the shared BFF and its packed SDK to publish and read the
addressed signer inbox. It denied a signer publishing without authority and
closed the direct Gateway invitation endpoint. A
result lookup withheld its receipt when approval was withdrawn or an
addressed row was missing. The lookup did not restore the missing row.
[Registered invitation journey](../../test/firestore-invoice-index.emulator.mjs)

Registered agreement exports use short-lived publications in the shared
Vault. The encrypted operation binds the requested version, format and
paper selection. Each fragment requires current authorization and current
signed trust evidence. The SDK checks the exact assembled length and digest
before returning the download. The local run used the shared portal BFF
and the packed SDK against the PostgreSQL Vault composition. It verified
the original and two-code proof pairs and withheld an existing export
after withdrawal of the download grant or a signer key.
[Registered agreement export](../../test/firestore-invoice-index.emulator.mjs)

The hosted startup tests reject a contract authority without registered
signing and invitations. A verified offline package builder also requires
registered download storage. The fully configured profile starts without
executing an agreement operation. The exact A4 and US Letter PDFs downloaded
through the BFF were rasterized at 203 and 300 dpi. The verifier decoded all
four QR faces with network access denied and rejected a repeated face.
The raster measurements matched the 78.5 mm symbol with its quiet zone at
both resolutions and paper sizes. Physical paper and phone camera acceptance
remains open.
[Hosted startup](../../test/document-access-token-resolver.test.mjs) ·
[Print evidence generation](../../test/firestore-invoice-index.emulator.mjs)

The offline export manager uses the existing host-scoped document store in
memory and Firestore. The local checks verify that concurrent preparations
yield one complete archive, that an independent reader receives the exact
bytes, and that alternate tenant or host scope, expired access and
substituted Firestore chunks fail closed. The Firestore integration also
checks that stored publication and part records carry the configured
expiration field. [In-memory host isolation](../../test/invoice-offline-export-storage.test.mjs),
[Firestore restart and protected parts](../../test/firestore-invoice-offline-exports.emulator.mjs).

The local PostgreSQL trial uses the SOS Vault to store wallet-sealed
originals and encrypted invoice metadata. An independent repository
reopens the exact version and walks both index pages without receiving
entries from another tenant or host. Inspection of the stored index row
checks that it omits the original identifier, organization reference and
document classification. Backend selection and migration of existing
production records remain deployment checks.
The same trial reopens the issuer's staged signing request and checks both
assignment isolation and withdrawal during approval verification. A retry
cannot reactivate the withdrawn approval. A separate client reopens the
same ML-DSA-65 proof for the PDF and UBL. A conflicting write leaves the
existing pair intact and creates no proof row for the proposed replacement.
[PostgreSQL original, index, signing and approval acceptance](../../test/vault-confidential-artifacts.postgres.mjs)

## Next release checks

| Boundary | Evidence needed in Test Network |
| --- | --- |
| Sign-in and session lifecycle | Actual enrollment, recovery, account disablement, expired and withdrawn sessions, and independently authorized ERP credentials. Capture issuer and client configuration and current ICA readback. |
| File intake and storage | Enabled format and archive policy, MIME and resource limits, per-account quotas, malware admission, access enforcement, retention, backup restoration and exact-byte readback on the deployed stack. |
| Provider and accounting access | Live approved endpoints and credentials, effective egress controls, cancellation and withdrawal during reads, correct recipient and service delegation, and import into the registered ERP with no duplicate draft or attachment. |
| Transport, keys and logging | Deployed TLS and headers, production key custody, credential rotation, protected security-event forwarding and end-to-end correlation with redaction. |
| Release artifact | Exact image digest, portal revisions, immutable dependency graphs, applicable ledger writes and authoritative readback, plus evidence for every applicable row and signed review of remaining gaps. |

[OWASP ASVS](https://asvs.owasp.org/) · [Document and invoice acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md)
