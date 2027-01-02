# Antifraud document gateways on OVH Test Network

Render one deployment for each existing namespace. The Personal and
Professional services have independent Kubernetes service accounts and
credential mounts. Apply these manifests only after the local release
gates pass and the operator approves the enrolled Test Network identities.

| Profile | Existing namespace | Enrollment Secret | Registry pull Secret |
| --- | --- | --- | --- |
| Personal | `gw-antifraud-personal-staging` | `antifraud-personal-test-enrollment` | `antifraud-personal-registry` |
| Professional | `gw-antifraud-professional-staging` | `antifraud-professional-test-enrollment` | `antifraud-professional-registry` |

The gateway image must include the trusted document source module.
That module supplies authoritative organization
and installation admission, tenant-scoped storage, upload quotas,
registered Communications, protected custody and the current issuer
services. It can read its issuer and storage enrollment from
`ANTIFRAUD_ENROLLMENT_DIR`. Give the two profiles distinct enrolled
signers, storage scopes and credentials according to the environment
governance. The Kubernetes account names and mounted files alone
provide no evidence of Fabric membership or transaction authority.

### Hosted portals and Gateway storage

This deployment applies to the document Gateway service. Firebase App
Hosting serves the Personal and Professional Next.js portal and its BFF.
The BFF verifies the Firebase identity and calls the enrolled Gateway over
HTTPS. The hosted BFF design uses the shared Vault interface with Firestore
when it needs durable session storage. This Kubernetes renderer has no
portal database configuration.

The PostgreSQL prerequisite below was prepared for the document Gateway's
local and OVH validation profile. It is separate from the portal project
and from the production adapter decision. Use the same approved adapter and
service boundaries in Test Network as those chosen for each production
deployment. The published SOS deployment pattern supports a Firestore Vault
with Google Cloud Storage for encrypted originals. On 31 December 2026 UTC
the running SOS, human and animal Gateway containers in OVH reported that
combination. Before selecting that pair for the Antifraud document Gateway,
prove its ordered cursor reads, atomic document operations, replay and
authorization withdrawal through the shared adapters. A working portal or
SOS deployment supplies different evidence from that document contract.

SOS Gateway revision `34a440be` passed the Firestore Vault paging contract
against the local Firestore emulator. The Antifraud protected invoice index
used that adapter to recover 27 records in two pages after closing and
reopening the Firestore client. The run verified idempotent recording,
isolation from another tenant with the same organization reference, and
independent Personal and Professional entries for the same original.
The configured Antifraud Gateway test uses the same journey for the shared
Firestore and PostgreSQL Vault adapters. It opens independent clients and
checks exact originals, access withdrawal and physical cleanup of expired
encrypted Communication groups, including cleanup at Gateway startup.
Google Cloud Storage readback and the enrolled service identities still
require evidence in the selected environment before promotion.

### PostgreSQL Vault prerequisite

Render each database prerequisite with an approved immutable PostgreSQL
Alpine image digest. The namespace already exists. The database is a
single StatefulSet with a retained 5 GiB claim and an internal Service.
Its ingress policy only allows the matched document Gateway selector from
that namespace. It denies PostgreSQL egress. This is test infrastructure
for the exact Vault adapter. Gateway rollout and authenticated Fabric
acceptance have their own gates.

```sh
node deploy/test-network/render-document-vault.mjs personal "$POSTGRES_IMAGE_BY_DIGEST"
node deploy/test-network/render-document-vault.mjs professional "$POSTGRES_IMAGE_BY_DIGEST"
```

Each namespace supplies independently enrolled resources before applying
the database manifest.

| Resource | Required input |
| --- | --- |
| Secret `vault-postgres-bootstrap` | `password` for initialization and local database administration |
| Secret `vault-postgres-runtime` | Separate `password` for the `vault_runtime` login |
| Secret `vault-postgres-tls` | Server `tls.crt` and `tls.key` for `vault-postgres.NAMESPACE.svc.cluster.local` |
| ConfigMap `vault-postgres-ca` | Public `ca.crt` that validates only the intended PostgreSQL endpoint |

Create the enrolled resources using the approved secret custody and never
pass passwords on command lines. The initialization script creates an
isolated database owner without server admin privileges. The server allows
that role over TLS with SCRAM and admits administration only over its
local socket. Changes to the runtime Secret after first startup require a
coordinated PostgreSQL password rotation. They do not rerun database init.

Use `--postgres-vault` with the document Gateway renderer to mount the
runtime password and CA in the Gateway only. The trusted source module
opens its pool with SOS Gateway's `readOperationalPostgresConfig`
and the shared `openPostgresVault` entry from SOS Gateway `e677360a` or an approved successor.
These use `POSTGRES_PASSWORD_FILE` and `POSTGRES_SSL_CA_FILE` and
verify the configured DNS hostname over TLS. The source injects the
SOS PostgreSQL Vault adapter under the specified host scope. The Gateway preflight checks for both
runtime mounts. For the database check, use its enrolled runtime login
and the namespace's CA to verify TLS, transactional write and readback.

Render the disposable connectivity Job with the immutable PostgreSQL
image already used by the target Vault. It uses the Gateway's namespace,
service account, network labels, password mount and CA. It waits briefly
for the new pod to reach PostgreSQL before attempting authentication.
It never becomes a ready Service endpoint and has no Kubernetes token
mount. Validate the Job with server dry run before creating it.

```sh
node deploy/test-network/render-document-vault.mjs personal \
  "$POSTGRES_IMAGE_BY_DIGEST" --probe > vault-probe.json
kubectl --context "$OVH_TEST_CONTEXT" create --dry-run=server --validate=strict -f vault-probe.json
```

Repeat for Professional. The created Job uses `verify-full`, checks the
negotiated TLS version and verifies the runtime role. It writes and
reads a synthetic marker in a temporary table and rolls back. It
checks plaintext refusal without transmitting the password. Require
successful Job completion and the exact `vault-tls-write-readback-passed`
log marker, then remove the Job. Its deadline and automatic cleanup also
bound a failed run. Check cross-profile network isolation separately.
This gate covers database connectivity and the runtime login.
[PostgreSQL server verification](https://www.postgresql.org/docs/17/libpq-ssl.html#LIBPQ-SSL-CERTIFICATES) · [Kubernetes Job cleanup](https://kubernetes.io/docs/concepts/workloads/controllers/job/#clean-up-finished-jobs-automatically)

### Google Cloud workload identity on OVH

The renderer can use the same Google federation paths as the SOS and UHC
Gateways on OVH. Pass the approved Google provider resource and, when the
deployment uses service account impersonation, its dedicated Google service
account. Run this separately for each profile with its own enrollment.

```sh
node deploy/test-network/render-documents.mjs \
  --google-federation "$APPROVED_PERSONAL_PROVIDER_RESOURCE" \
  --google-service-account "$APPROVED_PERSONAL_SERVICE_ACCOUNT" \
  --firestore-project "$APPROVED_PERSONAL_FIRESTORE_PROJECT" \
  --firestore-database "$APPROVED_PERSONAL_FIRESTORE_DATABASE" \
  personal "$GATEWAY_IMAGE_BY_DIGEST" "$SCANNER_IMAGE_BY_DIGEST"
```

The provider resource is `projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/providers/PROVIDER_ID`.
The generated ConfigMap contains an external account configuration. It contains
no private key. Only the Gateway mounts the time-limited projected token at
`/var/run/google-federation/token` and uses its ADC file at
`/etc/google-federation/adc.json`. Automatic Kubernetes API token mounting
stays disabled, including for the scanner sidecar. Omitting the federation
flags preserves profiles whose private module supplies another approved
credential source.

The cloud provider must trust the OVH issuer and its current public signing
keys. Bind access to the exact `system:serviceaccount:NAMESPACE:NAME` subject
for that Gateway and grant only its required data and signing permissions.
This rendering does not provision IAM, the registry pull credential, Fabric
membership or the private document source. Confirm a real token exchange and
authorized Firestore and KMS operations from the enrolled workload before
counting the cloud identity as verified.
[Google Cloud Kubernetes workload federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-kubernetes)

### Rehearse PostgreSQL Vault restoration

Run the local fixture with an isolated PostgreSQL instance, a synthetic
role allowed to create a temporary database, and a compatible
`pg_dump`, `pg_restore`, `createdb` and `dropdb` on PATH. The Gateway's
normal service account keeps its narrower runtime permissions.

```sh
npm run build
node --test test/vault-confidential-artifacts.postgres.mjs
```

Set `ANTIFRAUD_TEST_POSTGRES_URL` to the isolated loopback database and
`ANTIFRAUD_TEST_SOS_POSTGRES_MODULE` to the local SOS Vault fixture opener.
The opener accepts the supplied database URL, Vault scope and schema and
returns its repository and a cleanup function. The test restores the
scoped archive to a fresh database, reopens the Vault with its separately
supplied keys, checks exact invoice and payment evidence and verifies
preserved revocations. The test removes the temporary backup and
restored database. The local run used PostgreSQL 17.6.

For a snapshot taken before a withdrawal, also start the Firestore emulator
independently and run `test/vault-disclosure-revocation-recovery.integration.mjs`.
Set `ANTIFRAUD_TEST_SOS_FIRESTORE_VAULT_MODULE` to an absolute fixture module
exporting `openAuthorityVault(client, vaultScope)` for the shared Firestore
Vault. The test restores an older PostgreSQL snapshot, records new withdrawals
through the working Gateway scope, and checks access through the older
snapshot with the same current authority Vault. It also checks denial if the
current authority cannot be read or the working document Vault fails to
persist the withdrawal after the authority commits it.

Restore the document Vault with the same protected address key and current
authority Vault. Reconcile earlier withdrawals before opening backups made
before this control was introduced, rotating the protected address key, or
restoring the authority Vault itself. Keep service access closed until that
reconciliation completes.

### Document authority

The private module can export the `createDocumentServiceSource` returned
by `createDocumentAuthorityRuntime`. For a mounted PostgreSQL profile,
connect the approved policies and the shared SOS opener as follows.

```js
const documentAuthority = createDocumentAuthorityRuntime({
  configure: readReviewedDocumentConfiguration,
  openInvoiceVault: vaultScope =>
    openPostgresVault(vaultScope, readOperationalPostgresConfig()),
})
export const { createDocumentServiceSource } = documentAuthority
```

Supply `readReviewedDocumentConfiguration` from the private authority
bundle. It resolves the verified enrollment and custody for the received
network and host profile. The runtime opens the named Firestore database
and the same scoped PostgreSQL Vault. It closes them when assembly fails
or when the Gateway shuts down. Trusted enrollment tools can open the
same profile using `documentAuthority.openProfile` and close its source
after completing their approved changes.


The private module can return the `source` from
`createFirestoreDocumentServiceSource`. Pass through the Gateway's
`persistence` argument. Open the deployment's SOS PostgreSQL Vault under
`persistence.vaultScope` and pass its repository as `invoiceVault` and its
pool cleanup as `closeInvoiceVault`. The Vault holds invoice metadata,
originals, issuance approvals, signing requests, proofs, settlement receipts
disclosure grants, addressed delivery receipts and encrypted invoice
Communication jobs. The named Firestore client still provides admissions,
quotas, linked provider admissions and workload audit.
Supply the tenant wallet, protected storage keys, current
enrollment, approved issuer decision and key resolvers, registered
cryptography, provider reader and quota policy from the private module.
The helper verifies the canonical detached proof against enrolled issuer keys
and exact originals. A superseded key can verify its historical original
while its enrollment remains trusted. Withdrawal stops verification in that
index. The returned `enrollment` and `proofRepository` are for the trusted
registration and issuance processes. Before switching an existing host,
verify whether its former stores contain data. If they do, reconcile
originals, invoice metadata, approvals, requests, proof pairs, settlements
and their receipt bindings, addressed deliveries and checkout associations,
grants including revocations, and standing rule capacity into the approved
Vault. Verify exact readback before cutover. Quiesce invoice Communication
submissions and let existing encrypted job leases and replies expire before
switching a running host from the direct job store to the Vault queue. The
new queue does not consult the old store. The document runtime starts a
bounded maintenance pass when its listener opens and repeats it every
minute when the Vault adapter supplies `purgeExpiredDocumentGroups`.
The PostgreSQL and Firestore Vault adapters remove up to 32 expired queue groups per pass
from the resolved host's invoice Communication section. The request and
reply authorization deadline still applies independently. Verify cleanup
with the deployed runtime identity. An adapter without this capability
needs its own physical retention configuration. Untagged records from a
previous queue revision require an approved cleanup before cutover.
[Local configured profile test](../../test/firestore-invoice-index.emulator.mjs)

Supply `agreementProofAuthority` to add agreement proof signing to the
same document source. The authority supplies the approved agreement, access
policy, original and signer key. It may receive the configured section index
to resolve the exact filed original. The Gateway stores the ordered proof
records in the host-scoped Vault and rejects a stale append position. Before
enabling this profile on a host with existing agreement proofs, reconcile
the recorded sequence against the original storage and verify exact readback
from the target Vault. The Vault reads its own records only.
[Shared Vault proof test](../../test/vault-agreement-proofs.integration.mjs)

Supply `fulfillmentAuthority` to resolve approved orders and signer keys,
verify receiver signatures and select required invoice acceptances. The
Gateway stores the addressed requests and exact proofs in the same
host-scoped Vault. The invoice verifier resolves the proof under the
invoice's own tenant and organization and checks the current receiver key.
Reconcile any existing records from the separate Firestore adapters before
enabling this authority on a previously used host.

Hosted fulfillment also requires `invoiceCommunications.fulfillment` and
registered custody for the supplier and receiver. Use a released SDK with
this capability before activating the profile. The direct Gateway endpoints
close when the registered profile is active. Result lookup checks the
stored request or proof with current authority and does not create either.
The portal mounts its usual session authority with both
`resolveDocumentSession(cookie)` and
`resolveInvoiceCommunication(cookie, gatewayAccessToken)`. Only the
authorized receiver session supplies `signReviewedFulfillment`.
In the local composition, `ANTIFRAUD_TEST_REGISTERED_FULFILLMENT_SDK` can
select the absolute entry of a packed candidate for the shared BFF gate.
To include both actual browsers, set
`ANTIFRAUD_TEST_FULFILLMENT_PERSONAL_ROOT` and
`ANTIFRAUD_TEST_FULFILLMENT_PROFESSIONAL_ROOT` to isolated portal checkouts
using the same packed SDK, and set `ANTIFRAUD_TEST_PLAYWRIGHT_MODULE` to
the local Playwright entry. Use `ANTIFRAUD_TEST_PORTAL_NODE` for the portal
Node executable when it differs from the Gateway test runtime.

Hosted agreement profiles require `invoiceCommunications.agreementSigning`
and an enrolled agreement signing client. It enables registered encrypted invitation
listing and publication, review, original retrieval and proof submission.
The corresponding direct Gateway endpoints are closed.
The logical reads and submission all use POST on the DIDComm transport.
The original travels in bounded attachments. Result retrieval recomputes
the exact review or checks the stored proof under current authorization.
Registered invitation publication requires an authority with exact roster
readback. The result lookup checks the current approval and the addressed
rows without creating any invitation. Configure
`invoiceCommunications.agreementOfflinePackages` with the protected export
keys when the agreement authority supplies a verified offline package builder.
The hosted Gateway refuses to start with a builder and no registered download
store. The Vault keeps short-lived
copies bound to the session, format and paper size. Reads require current
offline export permission and signer status. The registered export profile
closes the direct Gateway download.
The shared portal agreement handler accepts `agreementCommunication` from
the trusted server-side session. Use the released SDK carrying that capability
before activating the profile. The local composition accepts an absolute
`ANTIFRAUD_TEST_REGISTERED_AGREEMENT_SDK` entry from an isolated packed
candidate to verify the BFF against the configured Gateway.
The real browser gate also accepts
`ANTIFRAUD_TEST_AGREEMENT_PERSONAL_ROOT` and
`ANTIFRAUD_TEST_AGREEMENT_PROFESSIONAL_ROOT` for both portal checkouts with
the same packed SDK. Set `ANTIFRAUD_TEST_PLAYWRIGHT_MODULE` for the local
Chromium runner and `ANTIFRAUD_TEST_PORTAL_NODE` for the portal runtime
when it differs from the Gateway test runtime.
For a physical print check, set `ANTIFRAUD_TEST_AGREEMENT_PRINT_EVIDENCE`
to an existing absolute output directory during that synthetic composition.
It writes the downloaded A4 and US Letter annexes, the exact agreement
package and a separate synthetic verifier policy, with UTC timestamps at
the end of each filename.

With a loopback Firestore emulator, set
`ANTIFRAUD_TEST_SOS_FIRESTORE_VAULT_MODULE` to the absolute path of a local
fixture that exports `openVault(target, host)`. The fixture creates a
Firestore client for the supplied named database, opens the shared
SOS `FirestoreVaultRepository` and returns `{repository, close}`.
Run `node --test test/firestore-invoice-index.emulator.mjs`. To run the
same journey against PostgreSQL, use the PostgreSQL fixture and URL
instead.

For governed sections, supply `documentSectionCatalogAuthority` to the
same source factory. Its change authorizer checks the organization
controller or other approved authority. Its current-approval verifier
rechecks that decision on every catalog read. The trusted source uses
`enrollment.documentSectionCatalog` to record the reviewed revision and
activate or withdraw it. The Gateway stores catalog revisions, approval
selection, section metadata and sealed uploaded originals in its host
Vault. Registered clients list and file through encrypted Communications.
Use the existing linked-provider admission for the exact tenant, owner,
section and provider document. The authority supplies the reviewed catalog
for its profile. Preserve existing approved records if migrating from a
custom Firestore section deployment and verify exact readback before
cutover.

The renderer's paired `--firestore-project` and `--firestore-database`
flags configure an explicit named cloud database. Use each profile's
approved resource from the private deployment inventory. The document runtime
passes the settings to the authority module's
`createDocumentServiceSource(networkKind, persistence)` export. The
Firestore adapter opens the named client through
`openFirestoreDocumentStorage(persistence.documentFirestore)`. Use the same
adapter for the module's document and session storage. Pass the adapter as
`storage` to `createFirestoreDocumentServiceSource`. The source reports its
database target and closes the client on shutdown. Startup rejects an adapter
with a different target or a missing invoice Vault. Readiness requires both
backends. The local configured profile test uses a loopback PostgreSQL Vault
and a local Firestore emulator.

Supply `communicationAuthority` from the deployment module. It authorizes
registration changes and opens the approved custody reference for the
authenticated client and its current assignment or accounting installation.
Use `enrollment.communications` from the trusted registration process.
Each index stores its own encrypted registrations and withdrawal revisions.
Bearer tokens and private keys stay outside the registry. A changed
registration or custody key generation invalidates the original request
binding for the asynchronous reply.
[Local Communication enrollment test](../../test/firestore-invoice-communication-admissions.emulator.mjs)

### Issue a portal source token

Open `enrollment.openPortalSourceIssuer` with the portal's registered
`clientId`, the source trust key's `kid`, its full Cloud KMS
`keyVersion` and an authenticated `resolveSession` function. Configure a
dedicated RS256 source-token key for each profile. Grant the deployment
identity access to read that public key and sign with that key version.
The Gateway checks the managed public key against the existing source trust
pin and sends only a digest for signing. Set the source and receipt-signing
keys separately.
[Cloud KMS signing permissions](https://docs.cloud.google.com/kms/docs/create-validate-signatures).

The resolver verifies the browser session and resolves its exact current
assignment, approved scopes and expiry from trusted state. Configure
`authority.tokenAdmissions.resolvePortalSession` to check that binding
again when the admission is written or used. The issuer verifies the signed
claims and requires a current protected admission before returning the
token. The bearer expires no later than the session or the Gateway token
limit.

For a deployment sharing protected Firestore state between the source issuer
and Gateway, supply `authority.portalSourceSessions`. The browser login
verifier must return the current subject and opaque session reference for
the registered client. The approval authority separately checks that
subject's exact document assignment, scopes and expiry. Enroll and withdraw
the binding via `enrollment.portalSourceSessions.admit` and `revoke` from
the trusted authority. With this option, open the managed source issuer
without a separate `resolveSession` callback. The same protected record is
checked when issuing the token and serving each source request. It holds
neither the browser cookie nor the issued token. Withdrawal during an
approval lookup withholds the original, including for a token already
issued. Use the deployment's existing session authority for recipient
admissions.

For a Firebase-hosted portal, `createFirebaseDocumentPortalLogin` adapts
the deployment's Firebase Admin Auth instance to the source session
registry. Configure the exact project, Firebase tenant if used, portal
client and session cookie name. Use the tenant-specific Admin Auth
instance when a tenant is configured. The verifier requests revocation
checking and looks up a protected enrollment using the verified UID and
cookie fingerprint. The enrollment supplies the document subject and
opaque session reference. The browser supplies neither. The issued
document token is capped by the Firebase cookie's expiry. Use the
adapter's current-login check on the corresponding protected login
record during session approval and readback to catch account disablement
or revoked sign-in without storing the cookie. Use
`createFirebaseDocumentPortalSessionExchange` behind the portal's
`POST /api/documents/session`. It validates the exact portal origin,
sign-in provider and a recent Firebase login before authorizing an
assignment, enrolling the new cookie fingerprint and issuing the
host-only cookie. The deployment supplies the browser sign-in flow,
the trusted assignment and enrollment callbacks, and Communication custody.
Use `createFirebaseDocumentPortalSessionEnd` for the portal's
`POST /api/documents/session/end`. Bind `endSession` to the same protected
Vault registry used for admission. The handler verifies the exact
cookie enrollment, revokes that session and expires the browser cookie.
An authorization or storage failure withholds the success response.
[Firebase session cookies](https://firebase.google.com/docs/auth/admin/manage-cookies)

Use `createFirestoreFirebaseDocumentAssignments` for the protected portal
assignment directory. An approved operator decision binds the exact Firebase
project, optional tenant, portal client and UID to a verified document subject,
organization, assignment, scopes and expiry. The deployment supplies the
operator decision check and authoritative assignment verifier. The account's
email is outside this binding. Keep the assignment revision with the protected
cookie enrollment and require the same live revision when admitting a session,
issuing a document token or serving a request using that token. Withdrawing the
assignment stops those uses. Reapproval creates a new revision and requires a
fresh browser session. Keep the cookie fingerprint enrollment and document
Communication custody in the deployment's trusted authority.

`createVaultFirebaseDocumentPortalSessions` connects that assignment
directory to the browser enrollment and protected session records in the
Vault. In both Next BFFs, the private session module exports its exchange
and end handlers. It passes `portalSourceSessionAuthority` as
`authority.portalSourceSessions` to the document Gateway source.

When a Firebase-hosted BFF and a Gateway on OVH need to share browser
enrollment, the private Gateway module can supply
`openPortalSessionStorage(storage, vaultScope)` to
`createDocumentAuthorityRuntime`. Open the shared SOS Firestore Vault with
the provided `storage.client` and exact `vaultScope`. Return the repository
as `vault` with the portal session protection `keys`. The BFF opens its own
Vault client for the same named database and host scope and uses the same
session keys in `createVaultFirebaseDocumentPortalSessions`. Configure
independent named databases and keys for Personal and Professional.
The BFF only needs the keys for sessions and its assignment authority.
The Gateway can keep invoices and their originals in its PostgreSQL Vault.
Hosted document startup requires the independent authority Vault for
disclosure withdrawals. The separate portal session Vault supplies it
by default. A deployment keeping sessions in its document Vault can use
`openDisclosureRevocationVault(storage, vaultScope)` to open the separate
shared Firestore Vault for withdrawals.

```js
// Add this to the document authority options for the hosted portal profile.
async openPortalSessionStorage({client}, vaultScope) {
  return {
    vault: new FirestoreVaultRepository(client, vaultScope),
    keys: await readReviewedPortalSessionKeys(vaultScope),
  }
}
```

Import `FirestoreVaultRepository` from the reviewed SOS Vault bundle.
The private authority supplies `readReviewedPortalSessionKeys` from its
approved session key custody.

The Gateway independently reopens the original admission and checks the current assignment
revision before issuing a token or serving an invoice. Configure the trusted
operator verifier, managed source issuer and registered encrypted
Communication custody separately for each portal.

For local acceptance with the shared SOS Firestore Vault, set
`ANTIFRAUD_TEST_SOS_FIRESTORE_PORTAL_VAULT_MODULE` to an absolute fixture
entry exporting `openPortalVault(client, vaultScope)`. Use it with the
PostgreSQL document fixture in the configured Gateway test. Run the
Firebase portal-session emulator test with the Firestore fixture alone
to exercise sign-in and sign-out through both BFFs.

Both backends check the session expiration on read. PostgreSQL needs an
operator-approved expiry cleanup policy for the three protected session
sections. Firestore TTL settings do not apply there. Re-enroll browser
sessions at cutover so an old cookie or token cannot be promoted from the
former storage backend. The assignment directory continues to use the
configured protected Firestore repository.

Issue on initial document access or renewal. Keep the same bearer for the
duration of an authorized operation and verify the current browser session
when reusing it. The Gateway checks the live session and assignment again
when the token is used. Configure the registered Communication custody
separately for the same subject, portal client and assignment.

Export the result of `enrollment.openPortalInvoiceCustodyResolver` as
`resolveInvoiceCommunication(cookie, token)` in the private portal module.
Its per-client opener supplies the registered SDK request sealer and reply
verifier for the exact verified assignment. The resolver reuses the
profile's browser session registry and Gateway token verification. It opens
custody only after matching the token's admission to the exact browser
session, and checks the admission again after the opener returns. A second
browser session for the same subject cannot reuse the bearer from the first.
Export the issuer returned by `enrollment.openPortalSourceIssuer` separately
as `resolveDocumentSession`. The deployment supplies the assignment
authority and custody implementation.

### Compose the release image

The public Gateway image supplies the executable and its runtime dependencies.
The separately approved private authority image supplies a code-only bundle
at `/bundle/`, with readable `index.mjs` exporting
`createDocumentServiceSource` and any private dependencies it needs. Supply
credentials through the runtime enrollment mounts and approved secret
providers. Keep them outside both image layers and the build context.

After the local release gates pass, render the Dockerfile from the immutable
Gateway and authority digests and build it in the approved image pipeline.

```sh
node deploy/test-network/render-document-image.mjs \
  "$BASE_GATEWAY_IMAGE_BY_DIGEST" "$PRIVATE_AUTHORITY_IMAGE_BY_DIGEST" > DocumentGateway.Dockerfile
```

The recipe copies the private bundle into `/app/document-authority/` and uses
BuildKit to import the module without build-time network access. It checks that
the module and its imports load under the Gateway's runtime user and that it
exports `createDocumentServiceSource` as a function. Open enrollment files,
storage and managed services inside that function at runtime. The manifest
selects this entry point by default. Runtime startup
checks the authority export and adapters and requires its scoped storage
readiness check. The shared source probes the invoice Vault, configured portal
session and withdrawal Vaults, and the named Firestore admissions database.
Startup also checks registered encrypted
Communications with `invoiceCommunications.indexReads` enabled for a hosted
invoice index. If the authority enables invoice settlements, it must enable
both `invoiceCommunications.settlements` and
`invoiceCommunications.receiptRecording` before the hosted Gateway will start.
Both operations use the registered encrypted Communication exchange.
If the authority supplies education booklets, enable registered listing,
package download and printable annex download together. A hosted document
Gateway refuses the incomplete configuration before serving requests.
The portal uses the enrolled Communication exchange for all three operations.
Test Network and production return 404 on direct `/v1/document-index`
paths and reject attempted invoice uploads to the generic artifact endpoint.
Portal backends submit the user's intent to the registered Gateway
POST and obtain its correlated result through the registered result POST.

Render one manifest per profile
with the applicable digest of the **composed** Gateway image. The same image
can serve both profiles when the approved authority bundle supports both and
their runtime enrollment remains separate.

The deployment fixes `ANTIFRAUD_DOCUMENT_INDEX_PROFILE` to `personal` or
`professional`. Document storage uses the SOS Gateway `scoped-v2` naming
contract, combining `DEPLOYMENT_ENV`, `NETWORK_MODE` and the stable
`HOST_STORAGE_SCOPE`. The Test Network renderer emits the prefixes
`staging_test-network_antifraud-personal__` and
`staging_test-network_antifraud-professional__`. Pass the runtime's
`collectionPrefix` to the authority's storage adapter for every protected
index and job. The document runtime requires this scope at startup.
Startup checks that the configured invoice jobs and settlement storage use
the selected prefix. To enable settlement in a profile, supply
`invoiceSettlementAuthority` when composing the named Firestore source.
Its `resolveAuthorizedInvoice` method reads the currently approved payer
decision and exact signed invoice version for the selected actor. Its
`readVerifiedReceipt` method verifies the transfer with the enrolled
provider. The source binds both operations to the same protected Firestore
profile as the invoice and sends them through registered encrypted
Communications. Use separate credential enrollment and keys even when
both profiles use the same Firestore project. Existing unqualified stores
require an explicit migration before their records can appear in these
new profile-specific indexes.

Enable signed invoice issuance by supplying `invoiceIssuanceAuthority`
when composing the named Firestore source. Supply the current approval and
withdrawal checks and a signer-key resolver bound to the exact employee
assignment. The source returns a trusted `invoiceIssuanceApprovals` writer
for the billing authority. The Gateway uses the same protected profile for
the approval, signing request, recipient originals and proof. Review and
registration use registered encrypted Communications. Paid licence approvals
use the canonical invoice manifest for the PDF and UBL. The payment receipt
remains separate evidence linked to that invoice.

For Professional Stripe Sandbox purchases with buyer intake on this
Gateway, use `enrollment.openProfessionalLicenceInvoiceAuthority` from the
named document source. Supply its exact HTTPS `buyerGatewayOrigin`, the
current issuer and buyer custody, and the approved Offer and payment decision
readers. The authority checks the recipient's live filing assignment in
that named Professional index before contacting Stripe. It uses the
source's protected issuance approvals. Export its
`resolveLicenseInvoiceDeliveryReadiness` and `resolveLicenseInvoiceDelivery`
functions to the CH Professional worker. The supplied
`readStripeCredential(issuerReference)` resolves the authorized test
credential for the same enrolled issuer at both boundaries. The open check
requires the exact hosted Checkout URL. The filing check requires a paid
provider read and a current independent decision for the exact Order. Keep
the credential in the issuer runtime. [Stripe Checkout session readback](https://docs.stripe.com/api/checkout/sessions/retrieve)

The local readiness gate uses two independent clients on the named
Professional database. Start the loopback Firestore emulator and run
`test/firestore-invoice-index.emulator.mjs` with
`ANTIFRAUD_TEST_LICENCE_STRIPE_SANDBOX=true` and a private test-only
`STRIPE_SECRET_KEY` to exercise a real Stripe Sandbox Checkout. The probe
requires an admitted buyer, denies a different host or tenant, withdraws
the recipient during provider readback and expires the session unpaid.
It covers pre-payment readiness, with synthetic issuer and buyer
enrollments. The complete browser payment and accounting journey has
separate acceptance.

For hosted supplier intake, supply `resolveInvoiceIntakeCustody` from the
private module. It binds the authenticated sender service and OAuth client
to the enrolled recipient reference and signing and encryption custody.
Use the shared authenticated Communication opener, configured with the
approved sender, recipient, audience, client and pinned keys. The sender
uses the Node SDK's registered delivery transport. The upload and result
routes are separate POSTs. Receipt retrieval reopens the exact committed
delivery and rechecks its authority before returning an encrypted reply.

Named document profiles use registered encrypted Communications to
grant, list and revoke access to indexed invoices. Admit each accounting
installation separately and supply `invoiceProofs.fulfillmentAcceptance`
when configuring `trust.workload`. That policy must resolve the receiving
requirements for the exact verified invoice. An empty requirement list is
an explicit decision for an invoice that needs no receiving evidence.
The Gateway checks the live installation, grant and proof before releasing
originals and records accounting access in the protected profile.

The approved scanner image must contain `clamd` and a current verified
signature database accessible to UID 1000 at `/var/lib/clamav`. The
rendered configuration makes ClamAV reject a database older than seven days.
Refresh the database in the scanner image and validate its immutable digest
with the rendered configuration before rolling out. The scanner container
uses a read-only root filesystem and does not update its own image.
The scanner receives original bytes over a pod-local Unix socket. The readiness
probe exercises the Gateway's scanner boundary and checks read access to the
named Firestore invoice collection using a one-result query with no invoice
fields. The storage probe has a four-second response budget. The liveness
probe checks the HTTP process independently. The internal Service is
ClusterIP. Use the approved Test Network ingress and TLS configuration when
connecting a portal. [ClamAV local socket configuration](https://docs.clamav.net/manual/Usage/Configuration.html)

The 30 December 2026 local container test used ClamAV 1.4.7 as UID 1000
with the configuration rendered for both profiles. The image's bundled
database 28210 was rejected. FreshClam validated and updated the database
to 28226. With that database mounted read-only, the daemon accepted harmless
input and detected the standard EICAR test string over the Unix socket.
EICAR is a harmless pattern that antivirus software recognizes to exercise
the detection path. It is used only to test the scanner.
Release acceptance still requires the immutable image containing the
refreshed database.

Build the scanner with `DocumentScanner.Dockerfile` on Linux amd64. Use an
empty build context and `--no-cache` so FreshClam checks the current database
even if the upstream image digest is unchanged. Verify the built image with
the rendered socket configuration and record the published digest and
`clamd --version` output in the deployment evidence.

```sh
docker build --platform linux/amd64 --no-cache --tag "$SCANNER_IMAGE_TAG" - \
  < deploy/test-network/DocumentScanner.Dockerfile
```

Render output using the actual immutable digests from the release pipeline.
Append an absolute authority module path only if it differs from the
installed default.

```sh
node deploy/test-network/render-documents.mjs personal \
  "$GATEWAY_IMAGE_BY_DIGEST" "$SCANNER_IMAGE_BY_DIGEST" > antifraud-personal-test-network.json

node deploy/test-network/render-documents.mjs professional \
  "$GATEWAY_IMAGE_BY_DIGEST" "$SCANNER_IMAGE_BY_DIGEST" > antifraud-professional-test-network.json
```

Rendering creates no cloud resources and writes no credentials. The operator
can check the named registry and enrollment secrets and submit the rendered
resources to Kubernetes admission on the approved OVH context.

```sh
node deploy/test-network/render-documents.mjs --preflight "$OVH_TEST_CONTEXT" \
  personal "$GATEWAY_IMAGE_BY_DIGEST" "$SCANNER_IMAGE_BY_DIGEST"
```

Repeat for `professional`, or use the paired OVH preflight:

```sh
node deploy/test-network/render-documents.mjs --preflight "$OVH_TEST_CONTEXT" \
  --pair document-profiles.json
```

The JSON file has two entries, `personal` and `professional`. Each value
contains the following deployment coordinates:

| Field | Value |
| --- | --- |
| `gatewayImage`, `scannerImage` | Immutable image references with SHA-256 digests |
| `firestore` | Named database coordinates with `projectId` and `databaseId` |
| `googleFederation` | Workload identity `provider` and workload `serviceAccount` |
| `postgresVault` | `true`, to select each namespace's own PostgreSQL Vault |
| `enrollmentFiles` | Nonempty array of exact filenames required by the reviewed authority bundle |
| `sourceModule` | Optional absolute module path in the composed Gateway image |

The paired mode validates both configurations before contacting the
cluster. It rejects reuse of a Firestore project/database pair or Google
service account, and requires both namespace checks to pass. A common
workload federation provider and common immutable images are supported.
Supply only deployment coordinates. Credentials are resolved through the
existing named Kubernetes references.

The preflight reports missing Secret references by
name and submits only a server dry run. For each image pull Secret, Kubernetes
must report type `kubernetes.io/dockerconfigjson` with a nonempty
`.dockerconfigjson` key, or type `kubernetes.io/dockercfg` with a nonempty
`.dockercfg` key. The report only names invalid Secrets. The paired command
checks every reviewed enrollment filename for a nonempty key and the
manifest mounts only those files on the Gateway. The authority validates
their contents at startup. For a single-profile check, pass
`--enrollment-file NAME` once per reviewed file. The single-profile
rehearsal without the list checks only whether the enrollment mount has a
nonempty file.
With `--postgres-vault`, the
Gateway mounts only the named PostgreSQL password and trusted CA files.
Preflight checks that the exact referenced keys exist and are nonempty. The
Kubernetes query returns a presence marker for each key and the report names
only missing resources or keys. The PostgreSQL connection and certificate
verification require separate runtime checks. A successful admission check does
not confirm that the images can be pulled, that the enrolled credentials are
valid or that the application can write to Fabric. A missing prerequisite
or a rejected dry run returns a nonzero status.
[Kubernetes dry-run behavior](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run)

On 31 December 2026 UTC, the OVH admission rehearsal checked both document
namespaces. Both Vault keys were present and both manifests passed server
dry run. The registry and test enrollment Secrets for Personal and Professional
were absent. The rehearsal used a deliberately unpullable Gateway image
reference and persisted no resources.

On 2 January 2027 UTC, both OVH document namespaces had one ready
`vault-postgres` replica and no Gateway Deployment. The separate client
Jobs passed strict server dry run, then connected through their intended
Service DNS name and CA using TLS 1.3. In both profiles the runtime role
wrote and read a temporary marker, rolled it back, and the server refused
a plaintext connection. Both Jobs were removed and read back as absent.
The first client attempts were rejected immediately after pod creation.
Both profiles passed with a bounded wait for the network route before
login. A separate probe in each direction verified that the other
profile's PostgreSQL endpoint refused the TCP connection. Those probes
used no database password for the cross-profile attempt. This verifies
the database prerequisite. The approved authority, independent Gateway
enrollment and committed Fabric writes remain open.

The paired preflight ran against the OVH API on 2 January 2027 UTC using
the existing per-profile workload federation configurations, distinct named
Firestore databases and the separate PostgreSQL Vault mounts. Both strict
server dry runs were accepted and both Vault mount checks passed. The
registry pull Secret and document enrollment Secret were absent in each
namespace. The paired command returned exit status 1. This rehearsal used
the existing registry base image digest and scanner digest. It establishes
API admission and configuration separation for the supplied targets.
The final image still needs the approved private authority and independent
runtime enrollment before startup and Fabric acceptance can proceed.

The follow-up exact-file rehearsal used synthetic enrollment filenames and
image references. Both OVH server dry runs accepted the restricted mounts, and
the real Vault password and CA mount checks passed. Both profiles stayed
incomplete because their registry and enrollment Secrets were absent.

After deployment, confirm readiness and run a fresh authorized write through
each actual Gateway identity. Retain its transaction ID, creator attribution
and authoritative record readback. Invoice authorization, Stripe Sandbox,
ERPNext and the synthetic emergency have their own end-to-end acceptance
evidence. [Document release gates](../../docs/DOCUMENT_PRODUCT_ACCEPTANCE.md)
