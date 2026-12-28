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
now records 55 with partial evidence and 290 open requirements. Level 3
conformance remains unestablished. Each result needs
the tested revision and environment, the observer, acceptance criteria,
the observed outcome and a durable reference to supporting evidence.
Record the reason and reviewer for any later inapplicability decision.

## Local evidence and its limits

| Register key | Observed behavior and limits | Evidence |
| --- | --- | --- |
| `access-policy` | The release guide defines document scopes and rules for exact originals, permitted invoice operations, withdrawal and data returned to accounting clients. Review the full deployed role and field inventory. | [Document release guide](../DOCUMENT_PRODUCT_ACCEPTANCE.md) |
| `identity` | Tests enforce signed access tokens, configured verification keys, correct purpose, expiry, audience, client, registered assignment and operation scopes. The Firestore test reconstructs the exact token admission. Deployed login, recovery, issuer enrollment and token lifecycle require environment evidence. | [Token and runtime tests](../../test/document-access-token-resolver.test.mjs), [durable admission test](../../test/firestore-document-admissions.emulator.mjs) |
| `accounting-enrollment` | The Firestore emulator reopens encrypted accounting connection approvals across Gateway clients. It checks live organization verification, exact role and installation binding, reduced workload privileges, and connection withdrawal during authorization. Admission for actual Test Network organizations remains open. | [Accounting connection test](../../test/firestore-accounting-connections.emulator.mjs) |
| `provider` | The file adapter refuses redirects and oversized responses. The QuickBooks reader uses the approved company and exact invoice ID and checks the PDF response before binding its digest. The trusted resolver blocks unassigned originals, checks current authorization after a read and retains withdrawals across restart. Managed egress and live connection enrollment remain to be verified. | [Provider HTTP tests](../../test/linked-document-disclosure.test.mjs), [durable provider admissions](../../test/firestore-linked-provider-admissions.emulator.mjs) |
| `files` | Gateway tests reject malformed invoice PDF and XML input and a filename extension that conflicts with the declared type. The accounting SDK rejects unsupported or inconsistent XML and a document type declaration. Verify the remainder of the MIME profile, resource budgets and malware controls in deployment. | [Gateway invoice file tests](../../test/document-index.test.mjs), Node SDK `test/ubl-invoice.test.mjs` |
| `scanner` | ClamAV 1.4.7 used a synthetic signature. Both portals rejected the marked PDF upload and linked XML, and withheld the linked original during a scanner outage. Hosted document processing now requires scanner configuration. The configured education route also denies a PDF or booklet export when the scanner blocks an original supplied by a trusted evidence adapter. The readiness route uses the same bounded scan path, rejects scanner outages and invalid replies, and recovers when the daemon reconnects. Production signature updates, inspection limits and deployed enforcement remain open. | [Scanner tests](../../test/document-file-scanner.test.mjs), [configured document runtime tests](../../test/document-access-token-resolver.test.mjs), `ERPNext document scan browser evidence - 261227-utc-215355.json` |
| `quota` | The Firestore emulator exercises concurrent byte and file limits, exact retries, account isolation and encrypted counters. Scoped section uploads check capacity before storage. Both local portals exercised concurrent invoice uploads at quota and an exact retry after gateway restart. Production inventory, configured limits, reconciliation and retention remain open. | [Quota persistence tests](../../test/firestore-document-upload-quota.emulator.mjs), [Section upload tests](../../test/section-document-index.test.mjs), `ERPNext upload quota browser evidence - 261227-utc-215900.json` |
| `downloads` | Indexed originals carry controlled media and download headers. The tests assert `nosniff` and `no-store` on protected routes. Proxy and browser behavior across all enabled routes needs separate evidence. | [Section download tests](../../test/section-document-index.test.mjs), [invoice file tests](../../test/document-index.test.mjs), Node SDK `test/document-section-route.test.mjs` |
| `portal` | Portal server tests limit document changes to the intended origin, resolve the current session and provider choices on the server, and project approved fields. The browser runs used laboratory sessions. | Node SDK `test/document-section-route.test.mjs` and `test/standing-invoice-portal-route.test.mjs` |
| `addressed-intake` | The local Gateway accepted the existing SDK's invoice attachment only with a matching enrolled sender and recipient. The emulator test checks exact bytes, interrupted indexing and replay, changed payload rejection and withdrawal before persistence. For protected links it also covered mapping changes during intake, unknown locators and provider withdrawal after indexing. Deployment-level partner admission and protected transport remain open. | [Addressed invoice intake test](../../test/firestore-addressed-invoice-intake.emulator.mjs) |
| `storage` | The Firestore tests preserve encrypted, scoped metadata and original references across reconnects. The configured Gateway test checks tenant-level isolation for exact originals, historical index admission and accounting downloads even when two tenants have the same organization reference. An isolated Firestore export and import restored the exact uploaded invoice representations, kept committed sharing and token withdrawals, and rejected the wrong key. Deployed key custody, backup coverage, retention and reconciliation after an older snapshot remain open. | [Linked original storage](../../test/firestore-linked-document-repository.emulator.mjs), [section storage](../../test/firestore-section-document-index.emulator.mjs), [exact original indexing](../../test/document-index.test.mjs), [recovery test](../../test/firestore-document-backup.restore.mjs) |
| `sections` | The catalog tests check the approved section revision and group rights. A protected organization selection uses a controller decision and revision check. Both local portals denied in-flight listings and refused original downloads from a new Firestore client after withdrawal. Section routes deny access after withdrawal before returning protected content. The education booklet and printable annex check the same exact selection and current holder approval. Both portals denied a withdrawn annex selection. Full business taxonomy review needs the original approved source. | [Catalog persistence](../../test/firestore-document-section-catalog.emulator.mjs), [section authorization](../../test/section-document-index.test.mjs) |
| `issuer-proof` | The Gateway checks the supplier proof against exact invoice representations and returns a limited status. When a source enables accounting supplier validation, the signed UBL identifier and scheme must match the verified issuer in the buyer's approved directory. Tests also bind ordered and independent agreement approvals to their selected version. The local agreement publication journey exercised the distinct filing-owner publication scope, denial of a different organization and late withdrawal before addressing the approved roster. Protected Firestore approval rows bind the exact publisher assignment and agreement version, preserve withdrawals after restart and reject stale retries. The Firestore publication adapter verifies the approval revision in the same transaction that addresses the roster. Revocation committed before that write leaves all recipient inboxes empty for the attempted publication. An indexed agreement source uses the runtime section index. Both local portal journeys denied signing preparation when the filing owner lost permission to read the section. The Firestore emulator confirms protected supplier approvals, buyer and issuer isolation, and withdrawal during a live directory check. The ICA client verifies the expected domain, jurisdiction, sector, network, DID and identifier, requires current evidence, and confirms that the enrolled binding did not change during HTTPS lookup. Production directory enrollment, signer custody and offline trust snapshots require environment evidence. | [Invoice proof tests](../../test/invoice-proof-verification.test.mjs), [accounting supplier and fulfillment tests](../../test/fulfilled-invoice-verification.test.mjs), [protected supplier approval test](../../test/firestore-accounting-supplier-admissions.emulator.mjs), [ICA supplier lookup tests](../../test/ica-accounting-supplier-verifier.test.mjs), [agreement approval tests](../../test/agreement-proof-manager.test.mjs), [durable agreement proof](../../test/firestore-agreement-proofs.emulator.mjs), [protected publication approval](../../test/firestore-agreement-publication-authorizations.emulator.mjs) |
| `booklets` | The export checks the holder and the exact selection and rechecks access before release. The persisted booklet lab exercised both browsers and separate offline verification. Physical paper, Expo builds and live trust remain separate checks. | [Booklet export tests](../../test/education-booklet-export.test.mjs), [education booklet acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md#education-booklet-verification) |
| `invoice-issuer-key-lifecycle` | The invoice proof tests distinguish active issuance from historical verification and withhold new offline packages after a withdrawal. Firestore emulator tests confirm encrypted scope, concurrent revision handling, current directory checks, and a revocation during lookup that survives reopening. Review deployed issuer enrollment, rotation and revocation with the target directory and status authority. | [Invoice proof tests](../../test/invoice-proof-verification.test.mjs), [protected issuer registry test](../../test/firestore-invoice-issuer-trust.emulator.mjs) |
| `invoice-offline-status` | The offline status authority verifies detached results from its managed signer and checks current issuer policy and receiving authority after signing. Tests exercise a withheld snapshot after in-flight policy or entitlement changes, expiry, scope mismatch and wrong signer. Deployed signer custody, policy enrolment and mobile trust freshness require environment evidence. | [Offline status authority tests](../../test/invoice-offline-status-authority.test.mjs) |
| `invoice-status-signer-custody` | A real local OpenBao Transit key signs both invoice status profiles, including a large acceptance snapshot. The scoped token is denied metadata and key export and cannot sign with an unrelated key. The Gateway can verify the returned proof independently. The deployment's TLS, signing credential source and protected public-key pin require Test Network evidence. | [OpenBao live gate](../../test/openbao-offline-invoice-signer.live.mjs) |
| `printable-invoice-annex` | The printable annex shares the same protected offline export entry point and current privileges. It returns a PDF of detached proofs with private cache controls. The authorization tests cover another tenant, invalid format parameters and a permission withdrawn during export. | [Invoice export tests](../../test/invoice-proof-verification.test.mjs) |
| `accounting` | Both browser portals and a real local ERPNext installation exercised separately authorized originals, fulfillment acceptance, one draft after concurrent import, and loss of access after withdrawal. The shared authorization paths use laboratory enrollments. A later ERPNext sandbox run blocked attachment to a draft with a changed line and the same total, then recovered the same draft after correction. The local HTTPS run added the authorized UBL and read back both exact private originals. ERPNext denied both files to the unassigned role. | [Destination readback tests](../../examples/erpnext/test_gudi_erpnext_import.py), `ERPNext configured invoice authority browser evidence - 261227-utc-214407.json` in the local evidence archive, [accounting verification contract](../DOCUMENT_PRODUCT_ACCEPTANCE.md#accounting-verification-before-draft-import), `ERPNext private PDF and UBL evidence - 261228-utc-003636.json` |
| `accounting-transport` | Loopback HTTP tests exercised the ERPNext destination's exact resource scope, redirect refusal before a second origin received a request, limits for JSON and PDF reads, and suppression of ERP diagnostics. Live local ERPNext confirmed authorized draft and private attachment readback and denied the separate unassigned worker. The accounting worker rechecks the verified invoice pair before each destination write and the worker test confirms that a withdrawn grant stops attachments after a draft is opened. Review deployed TLS, egress, credential provisioning and role mapping in the target environment. | [ERPNext transport tests](../../examples/erpnext/test_gudi_erpnext_transport.py), [worker authorization test](../../test/erpnext-accounting-worker.test.mjs) |
| `accounting-draft-state` | The ERPNext importer fixes draft and unpaid status and verifies the saved flags before attaching the originals. The local HTTPS run created a synthetic draft, recovered it on retry and refused lifecycle or payment controls before making ERP calls. Deployed role privileges and the separate operator workflow still require evidence. | [Draft importer tests](../../examples/erpnext/test_gudi_erpnext_import.py), `ERPNext draft-only import evidence - 261228-utc-004026.json` in the local evidence archive |
| `accounting-tls` | The ERPNext connector requires TLS 1.2 or higher and verifies the certificate and hostname against the installation's trust policy. A local private CA and TLS 1.3 proxy in front of the real ERPNext sandbox returned both existing drafts and exact private PDFs. An untrusted certificate and a hostname mismatch stopped before ERPNext request handling, and ERPNext denied the unassigned accounting role. Evidence covers only the connector-to-proxy hop in the local lab. | [ERPNext TLS tests](../../examples/erpnext/test_gudi_erpnext_transport.py), `ERPNext private CA transport evidence - 261228-utc-003326.json` in the local evidence archive |
| `audit` | The ERP workload run recorded discover, verify and download operations and checked the encrypted Firestore representation. Authorization-denial fixtures produced redacted Gateway events. Coverage for other actors, operational log access, forwarding, retention and alerting remains open. | [Workload audit adapter](../../src/firestore-invoice-workload-audit.ts), `ERPNext configured invoice authority browser evidence - 261227-utc-214407.json` |
| `dependencies` | A point-in-time npm production-lockfile advisory scan supplies evidence for its exact package graphs. The deployed image, temporary package overlays, site dependencies and documented remediation timelines require their own checks. | `Antifraud npm dependency audit evidence - 261227-utc-214810.json` in the local evidence archive |

The local ERPNext run used Gateway commit `69f1ddd`. The browser proof
used package candidates and synthetic enrollment with protected Firestore
emulation. The evidence archive records the exact commits for the tested
portals, SDK and components. Earlier section, agreement and education
results remain independent evidence for the versions that ran them.

## Applying the new local evidence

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

## Next release checks

| Boundary | Evidence needed in Test Network |
| --- | --- |
| Sign-in and session lifecycle | Actual enrollment, recovery, account disablement, expired and withdrawn sessions, and independently authorized ERP credentials. Capture issuer and client configuration and current ICA readback. |
| File intake and storage | Enabled format and archive policy, MIME and resource limits, per-account quotas, malware admission, access enforcement, retention, backup restoration and exact-byte readback on the deployed stack. |
| Provider and accounting access | Live approved endpoints and credentials, effective egress controls, cancellation and withdrawal during reads, correct recipient and service delegation, and import into the registered ERP with no duplicate draft or attachment. |
| Transport, keys and logging | Deployed TLS and headers, production key custody, credential rotation, protected security-event forwarding and end-to-end correlation with redaction. |
| Release artifact | Exact image digest, portal revisions, immutable dependency graphs, applicable ledger writes and authoritative readback, plus evidence for every applicable row and signed review of remaining gaps. |

[OWASP ASVS](https://asvs.owasp.org/) · [Document and invoice acceptance](../DOCUMENT_PRODUCT_ACCEPTANCE.md)
