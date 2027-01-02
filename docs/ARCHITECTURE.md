# Architecture and acceptance

## Multidomain gateway boundary

The gateway belongs to the Antifraud data space. The original ledger MVP implements the education qualification profile.
The separate document runtime covers private section intake and commercial
invoice intake, verification and disclosure as described in the [document product acceptance guide](DOCUMENT_PRODUCT_ACCEPTANCE.md).
Commercial invoice Fabric acceptance and animal qualification remain separate scopes.
The [attachment compatibility contract](DOCUMENT_PRODUCT_ACCEPTANCE.md#hl7-fhir-attachment-compatibility)
defines how a shared server adapter preserves an original file across the
native Antifraud Communication and a supported clinical FHIR profile.

A public request identifies an operation, governed domain and jurisdiction. It
does not contain a Fabric channel or smart-contract name. The gateway
authenticates the caller, resolves the tenant and active assignment, validates
the domain and jurisdiction, and derives the Fabric target inside a trusted
manager.

`<zone>` is a governed Fabric federation zone, such as `eu` or `na`. It is not
a country subdivision, administrative region or caller-supplied location. A
request carries the governed jurisdiction required by the business operation;
the trusted server maps that jurisdiction to one approved zone. Neither the
portal nor the SDK sends the zone or channel name.

“Fabric channel” never means a department, chat or message thread.
Communication records carry messages, attachments, review requests and
notifications. Organization departments and professional groups define
authorization scope; they do not create Fabric channels.

## Federated identity planes

The federation preserves these identity owners:

- `identity-global` owns natural-person identity commitments, personal-device
  key bindings and related identity evidence and events;
- `identity-<zone>`, including `identity-eu` and `identity-na`, owns legal
  organizations and their organization-scoped employees, controllers,
  locations and operational key bindings; and
- `animal-pet-<zone>` owns animal identity, ownership relationships and the
  existing animal clinical state.

Normal tenant organizations must not be written to `identity-global`.
Exceptional federation-governance bootstrap records, if required, need a
separate explicit policy and test.

## Domain evidence planes

Domain channels reference identity-plane assets using protected ledger-safe
identifiers. They do not duplicate confidential identities.

The current MVP channel family is:

- `qualification-education-<zone>` for education qualifications.

Other channel families require a separate governed increment and are not
defined by this repository yet.

## Qualification issuer identity and federation

An education-qualification write must keep three facts separate:

1. the legal identity of the claimed issuer;
2. whether that organization currently participates in the federation and
   advertises a qualification-confirmation service; and
3. the qualification evidence and its verification status.

`identity-<zone>` owns the first two facts. A verified participating
organization has an authoritative organization reference, tenant reference,
operational keys and discovered service endpoints. An organization that does
not yet participate may have only a protected claimed-issuer identity record,
created from a legal identifier and jurisdiction with explicit
`unverified` or `externally-verified` provenance. Such a record must never be
presented as tenant membership, issuer confirmation or controller authority.

`qualification-education-<zone>` owns the third fact. An employer attestation
references the protected issuer-organization identity and remains visibly an
employer assertion until an issuer proof or independently verified credential
is added. Confirmation appends issuer-owned provenance; it does not replace or
rewrite the employer assertion.

The portal must not choose either identity or qualification channels. Its
backend submits the issuer's legal identifier and jurisdiction. The gateway
normalizes them, resolves the organization, derives the governed zone and
records only protected references on ledger.

Issuer resolution therefore needs three outcomes rather than a binary lookup:

- `participant-resolved`: the organization identity and its authenticated
  tenant confirmation service are known;
- `identity-resolved`: the organization identity is known, but it has no
  federated tenant confirmation service; and
- `not-resolved`: no authoritative or explicitly provisional organization
  identity can be established under policy.

For `participant-resolved`, the gateway records the privacy-minimized
qualification anchor and queues a signed, idempotent tenant-to-tenant
confirmation request. For `identity-resolved`, it may record an employer
attestation with `awaiting-issuer-onboarding` status, but it must not fabricate
an issuer tenant or proof. `not-resolved` fails closed unless a separately
authorized workflow first creates a clearly provisional claimed-issuer
identity record.

### Addressed issuer inbox, not channel traversal

An issuer must never enumerate Fabric channels to find evidence that names it.
Fabric channel isolation is intentional, and a legal identifier is neither a
safe global search key nor proof of authorization.

Every successful qualification write must create a durable outbox event for
the writing host's local issuer-reference index. The index contains only the
protected issuer reference, opaque evidence locator, source host and channel
family, lifecycle status and event time. It contains no employee identity, raw
qualification, document, public legal identifier or bearer credential.

Discovery is host-to-host and does not require one central evidence index. A
participating issuer opens its inbox through its own tenant. Its home host
proves that the tenant controls the referenced organization identity and sends
an exact, authenticated discovery request to the approved peer hosts advertised
by federation discovery. Each peer searches only its local reference index and
returns matching opaque locators. The home host aggregates those results for
the issuer. A federation directory may cache host capabilities and routing
hints, but it must not become the authority for qualification state.

The issuer therefore sees only references addressed to its verified
organization identity and never needs to know the Fabric channel inventory of
another host or data space. The host that owns each locator enforces tenant,
channel and evidence policy before returning evidence or accepting a decision.
Local indexes are routing and recovery planes, not new sources of truth and not
copies of channel state.

If the issuer did not participate when the evidence was created, the writing
host's local index keeps the addressed reference pending. After onboarding
proves control of the same legal organization identity, the issuer's home host
binds its tenant service to that identity and performs the same exact discovery
against federation peers. Peer hosts can then return the historical pending
references from their local indexes. No historical channel scan is required.
External email or web notification may be added later, but it must carry only
a claim invitation and must not expose the evidence.

The exact cross-host protected-reference derivation is a protocol contract.
Implementations must not assume that tenant-local keyed hashes can be compared
between hosts. The federation must either issue a governed opaque issuer
reference during organization resolution or perform the exact legal-identifier
and jurisdiction match inside an authorized directory and return opaque
references to callers.

### Clearing House actors

The Clearing House exposes different views over the same addressed-reference
workflow. A host controller operates peer discovery, queues, retries, dead
letters, delivery receipts and unresolved protected organization references.
That operational role does not permit opening confidential tenant evidence or
confirming, rejecting, disputing or revoking an item for a tenant.

A tenant controller sees only references addressed to its verified
organization. It may act where controller policy permits or delegate exact
capabilities to an organization group: list inbox, open permitted evidence,
compare authoritative records, propose a decision, approve a decision or
submit the final signed decision. Group membership alone grants nothing; the
gateway requires active assignment, membership and reusable group
authorization for the requested action.

Host observability may expose total pending counts and aggregates by tenant,
addressed destination, domain, lifecycle and delivery state. It may resolve a
destination legal identifier and jurisdiction for an authenticated host
controller's operational display, but general logs, metric labels and
cross-host indexes carry protected organization references instead of raw
legal identifiers. Tenant controllers see only delivery state and safe errors
for items addressed to their organization.

Send private Gateway operations over HTTPS POST in an encrypted DIDComm
envelope. The Antifraud body is a JSON:API primary document whose `data[]`
contains one or more Communications. Each Communication can carry text,
reference documents, or reference an operation batch. A logical `GET` inside
an operation batch describes a read. It does not change the HTTP transport.
Schema.org `DigitalDocument` and `MediaObject` identify governed files and their
versions. Original file bytes or protected links with a multihash are carried
in the envelope's top-level DIDComm `attachments[]` and referenced by the
relevant Communication.

For supplier invoice delivery, POST `{request}` to
`/v1/didcomm/invoice-intake`. Inside the encrypted request, one
Communication references an operation document with an `InvoiceDelivery`
resource. Its logical operation is `POST deliver-addressed-invoice` and
`attributes.document` carries the canonical Schema.org graph. The
Communication references the original separately as a binary attachment.
The enrolled custody fixes the recipient. HTTP 202 acknowledges durable
acceptance. POST the same request to `/v1/didcomm/invoice-intake/_result`
to obtain `{response}` with the signed, encrypted receipt. The result
requires the original fingerprint, current sender and destination, and
the matching delivery and thread identifiers.

At the clinical interoperability boundary, use a shared server-side
transformer for supported profiles. The SOS clinical profile carries
`application/fhir+json` in `Communication.payload.contentAttachment`.
That attachment is an inner FHIR Bundle. For an iCalendar appointment, its
`Appointment` and linked `DocumentReference` describe the event and the
original `.ics` respectively. The file sits in
`DocumentReference.content[].attachment`. Antifraud binds that same file
through the relevant Communication's relationship to a top-level DIDComm
attachment. This applies to both delivery and index work. The canonical
Antifraud transport and the status of the cross-space transformer are defined
in the [attachment compatibility case](DOCUMENT_PRODUCT_ACCEPTANCE.md#hl7-fhir-attachment-compatibility).

A governed `CommMsgExtended` event and durable outbox provide the atomic
confidential event. Preserve queued time, attempt count, last
attempt, next retry, delivered or failed state, safe error category, source and
destination host references and receipt reference. Never expose bearer tokens,
message bodies, evidence or unrestricted diagnostics through observability.

Execution is tracked in [GitHub issue #1](https://github.com/antifraudservices/antifraud-gw-node-ts/issues/1),
after the exact released data-utils and SDK versions exist.

The first MVP is a manual employee workflow. A future machine endpoint or
artificial-intelligence agent is a separately registered service principal
with its own workload credential, bounded assignment, exact capabilities and
audit trail. It may propose a result when authorized but does not inherit
controller authority or bypass a required human approval.

### Issuer credentials presented through a wallet

A credential presented through an EUDI Wallet or another supported OpenID for
Verifiable Presentations flow is issuer evidence, not automatic federation
membership. Before registration, the host must verify the presentation and
holder binding, credential signature and type, issuer trust and jurisdiction,
validity and revocation status, and the policy authorizing the requested use.

When those checks succeed, the gateway may register a privacy-minimized
credential anchor and an `externally-verified` issuer proof in
`qualification-education-<zone>`. It links that proof to the resolved
organization identity in `identity-<zone>`. It does not create a tenant,
controller authority or confirmation service for the issuer. When a valid
issuer credential already supplies the required issuer proof, the employer
attestation need not wait for a duplicate manual confirmation; both provenance
paths remain distinguishable in history.

The channel catalog is extensible. A new evidence domain requires an explicit
domain definition, subject types, searchable claims, ledger-safe projection,
authorization rules, CCAAS inventory and executable tests. It must not be
introduced by accepting an arbitrary channel family from a caller.

## Evidence contracts and CCAAS lifecycle

One immutable `evidence-sc` CCAAS package may be installed on a peer and
committed on several channels, but every channel has independent state. For the
MVP, work is limited to the applicable identity boundary and
`qualification-education-<zone>`.

The governed CCAAS inventory must be extended for each approved education
qualification channel. At minimum, MVP implementation must:

1. add the channel to the governed inventory and join the intended peer;
2. map `evidence-sc` to that channel in the deterministic manifest;
3. evaluate `artifact-sc`, `artifactevent-sc` and `credential-sc` for document
   hashes, lifecycle events and signed evidence;
4. install the immutable package on each endorsing peer and approve and commit
   its definition independently on the channel;
5. define the endorsement policy and verify service discovery;
6. record package identifier, image digest, sequence, policy, genesis binding
   and approving members; and
7. prove create, read, status change and history after restarting the peer,
   gateway and CCAAS runtime.

Reusing unchanged contract code does not require a new package identifier, but
new channel membership, approval and commitment remain mandatory. If a new
domain needs different validation or a different ledger-safe schema, release a
new immutable package and advance the definition sequence.

The current evidence contract accepts `subjectId` and `issuer`. Contract tests
must prove that only protected ledger-safe values reach Fabric. If the existing
schema cannot enforce that requirement, it must be versioned before use for
education qualification evidence.

An attached subject identity document requires an exact active employee in
the attestor's organization. The evidence manager checks the authorized
organization's employee directory after validating the attestor. It resolves
each canonical content identifier in that organization's protected artifact
store and matches the SHA3-384 digest, media type and byte count before writing
the confidential payload or anchor. Verified content identifiers remain in the
confidential record. The evidence capability permits these scoped checks.
Controller directory access remains independently governed. Reference-only
subject evidence and age or relationship evidence retain their existing policy.

Employer evidence recording returns a ledger receipt and an employer proof
locator. Issuing an employer-signed identity or qualification credential
requires a separate authoritative binding between the exact employee, the
registered holder, and the employer's current review. The anchor's
`subjectReference` identifies the reviewed employee. Its `employeeReference`
identifies the reviewer. The SDK's OpenID4VCI
issuer validates a wallet key proof at redemption. Its issue callback requires
tenant-managed signing and must recheck the holder, active employment,
evidence revision and review authority before signing. An employer
qualification attestation and verification by a licensing body or source issuer
carry distinct provenance. The evidence route currently records the former.

The gateway's internal reviewed-identity reader can bind an offer to the current
approved revision and reread it at redemption. Its employee resolver must
supply the authenticated holder's active employment and the exact Antifraud
evidence subject in the same employer. Its approved-review reader must verify
current review authority and return the evidence revision approved for that
subject and the digest of the protected source reviewed. The gateway compares
those bindings to the ledger anchor and confidential record. The readback
checks that the evidence, approval revision, reviewer and approved names still
match. It returns only the approved name claims and their review provenance.
The employee manages their editable display name separately. Live issuance
requires a configured authoritative mapping and approved-review store.

The confirmed-qualification reader likewise requires the registered holder's
active employment and reads the authoritative evidence anchor through its
governed route. The host proof authority must verify the source issuer's
signature, current trust and revocation and return the evidence and digest
actually covered by the proof. A recorded decision or a proof locator cannot
serve as that verification. The offer binding pins the evidence, its source
issuer and the approval revision for another check at redemption. The reader
returns qualification and provenance references. The tenant signer remains a
separate component.

### Issuer claims in signed requests and credentials

The credential-presentation verifier reads the presentation JWT's `iss` as
the registered holder reference. It selects the holder's pinned keys and
binds the verified `sub` to the employee reference, the authorized tenant,
and the exact request. Each enclosed credential carries its own issuer.
The verifier checks that issuer against the credential trust configuration.

The workforce wallet approval endpoint verifies an employer tenant assertion.
Its `iss` and `sub` are the tenant DID in the request. The employee and
holder references are values in the request covered by the signature. The
approval receipt has its own configured issuer. A KMS can hold the signing
key while the assertion or receipt continues to identify its designated
issuer. Clinical SMART access tokens are outside this gateway's API profile.

### Reviewed workforce wallet approval

An authority-enabled HTTP composition accepts
`POST /v1/clearing-house/workforce/wallet-approval`. The employer tenant
signs the exact HTTPS endpoint audience and the canonical digest of
`tenant_did`, `employee_id`, `client_id`, `holder_reference`,
`configuration_id` and `nonce`. The gateway verifies that assertion against
current pinned tenant keys and consumes both its identifier and nonce.

The lookup is resolved through the authority's active employment and wallet
enrollment records. The configuration, evidence identifier and wallet key are
server-owned. Reviewed identity claims or canonical qualification values
come from the corresponding evidence reader. A wallet qualification requires
verified source-issuer claims tied to the exact protected source and local
subject. The receipt binds that subject's exact registered holder and the
request. The authority rechecks the employment, enrolled key and evidence
after signing. Deployments must supply the authoritative records, durable
replay storage and managed receipt signer to enable the route.

The Firestore replay adapter uses a transaction against the server-owned
environment namespace. It stores a digest of the consumed identifier and its
expiry. Firestore may remove expired reservations via the `deleteAfter` TTL
field. Replay decisions use the stored expiry independently of cleanup.
The local [Firestore replay integration](../test/firestore-wallet-replay.emulator.mjs)
requires an isolated loopback emulator and exercises contention across clients.

The shared OpenID4VCI issuer can use the Gateway's
`createFirestoreWalletOfferRepository` to reserve an external grant and its
nonce in one Firestore transaction. The repository stores opaque offer
records under the approved environment prefix and a hash of the issuer URL.
It supplies a `deleteAfter` timestamp for retention. Its
[local emulator test](../test/firestore-wallet-offers.emulator.mjs) uses two
independent clients and checks restart readback and issuer isolation.

The managed receipt signer uses a dedicated Cloud KMS RSA PKCS#1 SHA-256 key
version and a pinned public-key thumbprint. The workload identity requires
public-key read and signing permission on that key. The adapter sends SHA-256
digests to KMS and verifies the returned signature and key version locally
before releasing the RS256 receipt. The employer's separate credential key
signs the wallet credential.

The Gateway executable accepts `ANTIFRAUD_RUNTIME=reviewed-wallet-authority`
on an enabled governed network. It serves the approval endpoint and
`/healthz`. Set `ANTIFRAUD_REVIEWED_WALLET_ENDPOINT` to the exact HTTPS
endpoint used in the caller's signed audience and configure
`ANTIFRAUD_REVIEWED_WALLET_SIGNER_JSON` with the managed key's `issuer`,
`kid`, `keyVersion` and `publicKeyThumbprint`.

`ANTIFRAUD_REVIEWED_WALLET_SOURCE_MODULE` identifies an absolute JavaScript
module supplied in the trusted deployment. It exports
`createReviewedWalletSource(networkKind)` and returns the current Fabric
authority, protected identity and qualification readers, and a resource
cleanup method. This module is executable deployment code. The ordinary
Demo runtime cannot supply those records or activate this mode.

### Reviewed employment attestations

The reviewed employment issuer prepares a holder-bound attestation from an
approved employment revision. The authenticated composition supplies the
issuer, holder, relationship and enrolled wallet key. Its source resolves the
current approval for those exact bindings and provides the verified dates and
authorized employer signing key. The employment source can substantiate a
closed period. Workforce access follows the separate active-assignment policy.
The Vault permanently binds an employment relationship to its verified
individual. Corrections and wallet rotation may replace the facts or device
selection under that same binding. A withdrawal retains the protected subject
reference. When a legacy withdrawal lacks that reference, the employer must
review a new relationship under a new reference before issuing evidence.

The manager encodes the approved facts with the shared employment evidence
contract, checks the detached ML-DSA-65 proof against the selected employer
key, and rereads the approval. The source's conditional commit must check the
same approval and persist or recover the exact proof atomically. The manager
confirms the committed version, bytes, signature and current approval before
returning the attestation and its two printable proof parts. A replay
reopens the committed proof before calling the employer signer.

The optional offline export independently selects the exact previously
issued version, checks the live employer and wallet approval, and asks the
configured status authority to sign its bounded validity window. It
verifies the status signature against the configured status key and
reopens the approval before returning the evidence and two-QR PDF annex.
A corrected or withdrawn review blocks this export. The saved snapshot's
expiry and the verifier's trusted minimum revision bound offline use.

The Personal document Gateway can deliver issued employment evidence
through `POST /v1/didcomm/communications` and its asynchronous
`POST /v1/didcomm/communications/_result` endpoint. A registered wallet
requires the `employment:export-evidence` token scope and active assignment
capability. Its JSON:API operation document refers to the exact
`EmploymentAttestation` version and paper size. The configured authority
resolves the employer, relationship and holder key using the active
assignment and the device enrollment. The client supplies none of these
bindings. Each Communication carries one operation.
`prepare-employment-evidence` returns the export handle, content ID, size
and expiry inside the encrypted result. `read-employment-evidence` returns
each chunk in a DIDComm attachment. The inner `GET` describes a read and
both HTTP calls use POST.

The temporary package contains the exact attestation, the pair of QR
parts, the separately signed status snapshot, and the A4 or Letter PDF
annex. Its encrypted Vault entries are scoped to the registered client and
enrollment and expire within 120 seconds or at the signed status deadline,
whichever comes first. The Gateway rechecks the approval before releasing
a result, including cached replies and chunks. A previously downloaded
offline copy remains subject to the verifier's trusted status window.

The local composition used synthetic approved records and key custody with
the packed shared verifier from `ea2a4ee`. The Gateway suite passed 209
tests. It exercised incorrect employer and wallet
bindings, withdrawal, changed dates and mismatched proofs. The verification
fixture used a separately signed credential status.

`createVaultReviewedEmploymentSource` uses the shared SOS sectional Vault
and the protected document codec. It binds the issuer and tenant through
trusted configuration. A server-owned write compares and advances the
review revision. The current holder and the enrolled device key come from
that review. Issuance compares the exact approval digest and persists the
proof in the same declared Vault transaction. Each retry for the same
approval recovers the retained proof. A later review can withdraw a device,
correct dates or withdraw the whole relationship while retaining earlier
proofs in protected custody. The Vault addresses contain keyed digests.

The same integration test exercised Firestore and PostgreSQL with synthetic
reviews and the packed canonical encoder. Both adapters recovered the
same receipt through independently opened clients after closing the
writers. A correction between signing and commit prevented the stale write,
and another tenant and a withdrawn wallet were denied. The shared SOS
Vault fix at `64f201af` also passed a cold bootstrap with eight same-schema
openers and rolled back a partially initialized schema before retry.
Antifraud repeated employment readback and seven invoice-index storage
checks through that corrected PostgreSQL adapter. The enrolled employer
source, deployed status authority, wallet portal integration and OVH rollout
remain in the cross-product acceptance work.

## Source evaluation

The current shared gateway implementation may provide a starting point only
after a capability-by-capability audit. Compare claims-first validation,
encrypted persistence, workforce authorization, zone routing,
communication transport, process-owned key custody, OpenAPI and SDK coverage,
and local through Test Network evidence. Record every capability as adopted,
already equivalent, profile-specific or rejected. Never merge an entire
product branch or inherit its identities and deployment configuration.

### Parity with SOS Gateway

Prefer the same implementation for capabilities that are neutral across the two
gateways. Compare each capability against the current SOS Gateway and reuse the
equivalent contract and implementation from its owning library when it preserves
the same authority, isolation and persistence rules. This applies to trusted
organization and employee resolution, exact access grants and revocation,
tenant routing, confidential storage, evidence integrity, audit and
authoritative readback. Record the disposition before implementation and prove
equivalence through the normal callers of each gateway. Keep sector policies
and the native clinical FHIR model at their owning boundaries.

For healthcare billing, the health adapter can accept a supported EHR FHIR
`Invoice` and associated file references. It preserves available source files,
proof and provenance and presents the allowed commercial information through
the Antifraud document model. The invoice is distinct from an insurance claim,
adjudication and payment. Granting access to billing data has its own policy
boundary and does not confer access to the clinical record. This describes the
planned integration boundary; it does not add a new public invoice route.

### Delegated document access for external applications

The document runtime uses the SOS Gateway `scoped-v2` naming contract. The
stable host scope, deployment environment and network mode qualify storage
before the verified tenant and organization delimit access to records.
The scope comes from server configuration. The document profile selects the
product surface and the database adapter selects the physical backend.

The invoice Vault is opened inside each document Gateway process. Personal
and Professional each use a configured host scope and their own admitted
organizations. They reuse the SOS Gateway repository contract and tested
PostgreSQL adapter. A portal BFF requests an authorized invoice from its
Gateway through the SDK and encrypted Communication transport. Its own
session or profile storage is separate from the invoice Vault. Connect
Health invoice projections also read from the document Gateway while the
clinical index remains with its health provider's Gateway.

Both document portal BFFs use a shared session authority module. The
Vault-backed composition puts cookie fingerprints, session references and
document admissions behind the same scoped repository contract. The
Gateway reopens that session when checking a document token. The portal's
verified Firebase identity and current assignment remain independent
inputs to every session authorization.

Confidential Storage owns the protected originals and indexed metadata.
The Gateway opens its document authority under the configured host scope.
The deployment source opens the named Firestore database for enrollment. The same source
must supply an invoice Vault repository for the configured host. The
Gateway passes its own derived host scope to the Vault-backed originals,
invoice index, issuance approvals, signing requests, issuer proofs, settlements,
disclosure grants, addressed delivery receipts, checkout associations, encrypted
Communication jobs and offline export publications and parts.
The repository must support transactional writes across declared documents
and ordered cursor reads over protected search attributes. The readiness
probe checks both the Vault and the named Firestore connection.
For a hosted portal whose BFF and Gateway use different infrastructure,
the private authority may select the shared SOS Firestore Vault for
browser session references. The Gateway opens that adapter with the
profile's own named database and host scope. The portal opens its own
client for the same session records and uses dedicated session protection
keys. The Gateway still reads the exact document originals and applies
its authorization policy through the configured document Vault. Scope,
assignment checks and session withdrawal apply on every access.

### Shared TypeScript storage adapters

`antifraud-data-utils-ts/vault-repository` owns the portable record and
query types and the base `IVaultRepository` contract. Confidential Storage
owns document protection and the application authorizes access. The host
selects the Vault implementation and provides its trusted scope and
database client.

`antifraud-storage-adapters-ts` is the proposed shared implementation
package. Use separate entry points for Firestore and PostgreSQL on Node,
Expo SQLite on native devices, and IndexedDB on the web. Client bundles
must resolve their own entry points without loading server database drivers.
Expose a portable repository boundary and test transaction, cursor,
retention and blob capabilities wherever a consumer needs them. The
existing Firestore and PostgreSQL implementations still live in SOS Gateway
and are the source to reuse for the extraction.

The Expo 54 reference template uses its own SQLite and IndexedDB
implementations behind the legacy job Vault contract. The newer SOS
Personal Expo working implementation injects a `VaultBackend` into
`ConfidentialVault`. Native uses `expo-sqlite` and web uses IndexedDB.
Its `sos-sdk-core-ts/vault-repository` import re-exports the neutral Antifraud
contract. PostgreSQL and SQLite have separate transaction and schema
implementations. A further SQLite driver can be injected after it passes
the same repository contract on its runtime.

CouchDB and MongoDB are possible future adapters. Evaluate each against
the required capabilities before enabling it for a document profile.

### Portal BFF storage adoption

All six portal BFFs must use the shared Vault contract and reusable
adapters for protected state they persist themselves. Each deployment selects its
adapter and owns its storage scope, service identity, authorization policy
and protection keys. The same adapter can target separate Firestore databases.
When a portal and its Gateway need to validate the same session, give both
services scoped access to the session records for that portal profile.

| Portal BFF | Evidence and remaining acceptance |
| --- | --- |
| Connect Health Personal | Uses the neutral `IVaultRepository` with a portal-owned transactional Firebase implementation. Shared adapter migration and hosted readback remain open. |
| Connect Health Professional | Uses the neutral `IVaultRepository` with a portal-owned transactional server implementation. Shared adapter migration and hosted readback remain open. |
| Antifraud Personal | Its session route delegates to the configured authority. Local tests exercise that authority with the shared Vault and a separate Personal scope. Verify the hosted authority and profile. |
| Antifraud Professional | Its session route delegates to the configured authority. Local tests exercise that authority with the shared Vault and a separate Professional scope. Verify the hosted authority and profile. |
| Antifraud Controller | Uses the Gateway for canonical records. Controller `main` at `7659765` stores its catalogue publication policy and new audit events in the shared transactional Firestore Vault from SOS Node SDK 0.12.1. Local emulator tests reopen the repository, retain the historical audit, and verify scope isolation, denial and one committed revision under concurrent writes. The deployed Controller still needs its policy encryption key and hosted readback. Controller `5993aef` also reads registered catalogue profiles through the shared Vault adapter at their existing server-only addresses. The Firestore emulator confirmed exact legacy readback and rejected a row belonging to another account. Host admission policy and decision storage still use direct Firestore. |
| Connect Health APIs | `main` at `f8fff77` pins published SOS Node SDK 0.12.1 and selects its shared transactional Firestore adapter for hosted use. The local Firestore emulator and browser proved independent client readback, key revocation, correct quota, duplicate suppression and denial of direct anonymous reads. Verify deployment and hosted readback. |

The Gateway remains authoritative for indexed originals. A portal reads
them through the authorized SDK and encrypted Communication path. Portal
Vault access covers BFF-owned state and explicitly shared session records.

The [portal session security evidence](security/ASVS_DOCUMENT_RELEASE.md)
records local restart, cross-host isolation and withdrawal checks for the
two Antifraud document portals.

### Protected document persistence

Temporary offline exports use the SOS Vault's declared transactions for
protected part batches and the conditional publication. The storage address
remains bound to the configured host and the encrypted publication to the
tenant, assignment and invoice version. Each read enforces expiry. The
configured runtime uses the Vault's bounded retention pass to remove expired
publications and parts. If an older deployment used direct collections, let
its short-lived export handles expire before switching. New requests open
fresh exports through the configured Vault.
For durable originals, `createVaultConfidentialArtifactStore` connects the
existing wallet-sealed artifact format to the sectional read and declared
document transaction of the SOS Vault. A protected manifest and its
chunks commit together in the host's scoped originals vault. The document
Gateway must obtain the organization and tenant from its live admission
before selecting the corresponding artifact view. This store sits behind
the existing `artifacts` source port. An operator must migrate any
originals already held in another backend before changing a live source.

The [local PostgreSQL acceptance](../test/vault-confidential-artifacts.postgres.mjs)
uses the SOS `PostgresVaultRepository` on PostgreSQL 17 and the existing
managed wallet. It verifies concurrent exact retries, a multi-part PDF
read through a new PostgreSQL pool, and isolation between hosts and
between tenants that share the same organization reference. The fixture
loads a local module via `ANTIFRAUD_TEST_SOS_POSTGRES_MODULE`. Its
`openVault(connectionString, host, schema)` initializes the isolated SOS
schema and returns a repository and close function. Supply the isolated
loopback database through `ANTIFRAUD_TEST_POSTGRES_URL`.

The invoice index can use the same Vault through
`createVaultInvoiceDocumentIndexRepository`. Its metadata is sealed with the
existing protected index codec. The repository uses a blind tenant and
organization lookup and the Vault's ordered document cursor. The local
PostgreSQL acceptance checks two-page discovery, exact readback, encrypted
metadata at rest and host and tenant isolation.
`createVaultInvoiceIssuanceApprovals` stores signed-invoice approvals and
addressed signing requests using the same review and withdrawal policy as
Firestore. The PostgreSQL trial reopens the signing request from another
client and withholds the signing material when the approval is withdrawn
during review. The Vault proof repository commits the same verified issuer
proof for both exact representations in one transaction. The PostgreSQL
trial registers an ML-DSA-65 signature, checks retries and refuses a partial
rebinding of the pair. Removing an issuance approval withholds new signing
while the committed proof remains available. A second local acceptance test
starts each configured Gateway profile against the SOS PostgreSQL Vault
and a separate named Firestore emulator database for its other authorities.
It runs encrypted signing, verification, the accounting grant lifecycle and
settlement readback, then checks that the earlier direct invoice collections
stay empty. This proves the configured code path with synthetic identities.
Deployment still requires the approved Vault connection and authority for
each host. The current SOS Firestore Vault does not implement the ordered
cursor contract needed by the invoice index. Use the tested PostgreSQL Vault
for this composition until another implementation passes the same contract.
Jobs still use a protected Firestore repository. The settlement
manager uses the same allocation policy independently of the backend. On the
configured Gateway, the Vault commits the updated invoice balance and the
provider receipt binding in a single transaction. The binding is scoped to
the owner tenant and organization and points to one invoice version and
adjudication. PostgreSQL tests race two invoices for one receipt, recover the
winning balance from a separate connection and verify the losing balance
remains unchanged.

The Vault disclosure repository reuses the existing grant protection and
revocation policy. It pages by a blind index bound to the accounting
installation or source invoice and omits revoked grants from discovery.
Readback and exact retries still recover the original revocation. A standing
rule reserves its per-issuer capacity with a revision guard, then grants PDF
and UBL as one transaction while the active rule is locked. PostgreSQL tests
cover competing reservations, expired rules and cross-client recovery.
The same two registered encrypted POST endpoints handle rule creation,
listing and withdrawal. An admitted job determines the rule ID, and the
result lookup reopens the protected rule. The historical seed binding
allows the owner to withdraw access during an issuer outage.

The commercial document runtime enables scoped exact-version access. An authenticated application reads
through the gateway that serves the exact source index. Personal and
Professional provide the corresponding owner or delegate with document intake,
grant review, and revocation. Neither portal supplies authority over a
different index. An individual, an Individual Organization and a Legal
Organization each resolve to the correct governed index and controller.

| Boundary | Required evidence |
| --- | --- |
| Recipient organization | The legal identity and a current authorized representative have been verified under the applicable identity and evidence policy. A verified email is evidence of a contact channel. The recipient may operate through an approved service and does not need to host its own index. |
| Client installation | The gateway trusts the registered application and its exact installation or customer account. For a hosted product, bind the request to the specific accounting firm and tenant. For local software, bind the registered connector at the accounting firm. A software vendor's identity alone does not identify the firm on whose behalf it acts. |
| Human or automated actor | For interactive access, check the authenticated employee, current membership and delegated role. For automatic access, require a separately approved service grant for the exact firm, installation, client index, purpose and actions, and record the service as the actor. |
| Document disclosure | The index owner or authorized controller approves the exact recipient and the relevant document set, including whether future documents that match the rule are covered. Check category, action, purpose, expiry and revocation at every read. Listing, reading metadata, downloading a protected file and submitting a document require separate capabilities. This commercial profile provides no emergency override. |

The source gateway returns only authorized documents or opaque references.
The client may ask for changes since its last successful read within the
current grant, without learning that unrelated documents exist. It can then
prepare a supplier bill with the original file and source reference. The
destination system remains authoritative for its accounting record and any
posting approval. Record actual actors and the version read, keep the
original issuer and source provenance, and prevent duplicate drafts when the
client retries. The grant does not authorize access to the owner's email,
upstream systems or other indices.

Acceptance requires a real external client to discover a new document added
through the normal source portal and read the matching data or file from the
authoritative gateway. Repeat with an unrelated customer index, an unapproved
installation and an unauthorized role. Revoke the owner grant and verify
that the existing client can no longer discover or retrieve the document.
Prove the automated service grant separately from an interactive employee.
Copies already lawfully downloaded are handled under the recipient's
retention and deletion obligations. See the [document product acceptance guide](DOCUMENT_PRODUCT_ACCEPTANCE.md)
for implemented routes, local evidence and outstanding integration gates.

### Selective verification synchronization

The verification increment follows the reviewed GW CORE 1.26.1 contract
(source integration `83b79c4fb25976d79bc82620058c55e0d2f4ccd7`) without
inheriting its application model or deployment identity.

| Contract | Disposition | Neutral owner |
| --- | --- | --- |
| Pinned signature, JOSE policy and exact request digest | adopted | `antifraud-data-utils-ts/clearing-house` |
| Active registered holder, workforce assignment, group authorization and exact use permission | profile-specific | `CredentialPresentationAuthority` and `CredentialPresentationVerifier` |
| Current issuer trust, credential state and single-use presentation | adopted | required authority and replay ports |
| Public schema.org and Gaia-X organization credential routes | adopted with explicit configuration | Read-only publication of reviewed signed artifacts for configured scopes |
| Signed Gaia-X Standard Compliance result, explicit rules and exact credential coverage | adopted | `GaiaXSubmissionAuthority` and `GaiaXComplianceVerifier` |
| Signed tenant endpoint and receipt primitives | already-equivalent | shared neutral tenant trust and receipt contracts |
| Clinical SMART token and EHR transport | profile-specific | outside the education-qualification gateway |
| FHIR resource and clinical manager imports | rejected | canonical resources remain Schema.org and JSON:API |

`CredentialPresentationAuthority` reads the current holder registration, actor,
issuer, credential state and permitted resource use. An unavailable provider,
unknown issuer or incomplete policy is a denial. The authorization is bound to
the authenticated tenant, organization, employee, active assignment and exact
controller-authorized group. The presentation signs the nonce and digest of
its requested resource, jurisdiction and verification capability.

`PresentationReplayStore.consume` must be atomic. Memory implementations are
valid only for the memory test profile. A multi-replica Fabric profile must
supply durable shared replay storage and current Fabric-backed authority.
Configured provider names do not constitute proof of channel activity; actual
Fabric readback and runtime acceptance remain separate gates.

`GaiaXSubmissionAuthority` resolves current tenant signing keys and the approved
engine for an authenticated verifier. The adapter sends the signed VP using
`application/vp+jwt` and accepts only `application/vc+jwt`. It rechecks current
authority after the engine responds, then validates the pinned engine
signature, Standard Compliance label, configured rule version, validity and
exact credential ID/digest coverage. It preserves the engine's signed
credential. No nonce is invented for this external Standard Compliance
credential profile; the separate tenant Clearing House request/receipt
protocol retains its nonce and authorization-context binding requirements.

The public HTTP composition enables neither verification operation unless its
manager is supplied explicitly. The Demo entry point retains its existing
scope. No external-engine availability, production deployment or ledger write
is inferred from local composition tests.

## Organization service-catalog boundary

The controller owns organization structure, including departments, employee
groups, Schema.org Places and client Services. Those concepts remain separate
in storage and in the portal. Creating structure never publishes it.

An actor with the separately reviewed `controller.catalog.publish` capability
may mark a Place or Service public. The gateway builds the organization catalog
from the shared claims-first contract and trusted server configuration for
publisher jurisdiction, sector, media type and access URL. The browser cannot
select those values. A public Service must belong to a public department and
reference at least one public Place in that same department.

The public graph contains only Schema.org Organization, Place and Service
resources plus its DCAT descriptor. Scheduling, Slots, Appointments, subjects,
research studies, contracts and payments are outside this manager. FHIR
translation, if required later, is an adapter concern rather than a second
canonical write.

## Service booking decisions

The non-clinical booking manager applies decisions to an existing booking
and its exact slot in one organization-scoped transaction. The host resolves
current authority for the exact command from an authenticated actor. The
manager checks the stored organization and, for a recipient, the stored
recipient reference. It replays only a receipt for the same actor, action,
revision and slot. A provider or recipient decision carries no clinical
record permission.

| Reviewed scheduling capability | Disposition | Owner |
| --- | --- | --- |
| Decision, revision and slot-hold rules | Adopted | `antifraud-data-utils-ts/booking-transitions` |
| Atomic booking and capacity writes | Adopted | Booking repository transaction in the provider host |
| FHIR scheduling and response projections | Profile-specific | Health exchange adapter |
| Clinical route, Task and reminder models | Rejected as dependencies | Independent domain adapters |

Composing the HTTP handler with a booking repository and a trusted session
resolver enables `POST /v1/service-bookings/decisions`. JSON requests carry
`bookingReference`, `slotReference`, `expectedRevision` and `action`.
The resolver authenticates the bearer and supplies current authority for the
exact decision. Successful requests return the committed reference, slot,
revision and status with `Cache-Control: no-store`. The handler returns
`400` for invalid input, `401` for an invalid session, `403` when authority
is missing, `409` for a conflict and `503` when authority or storage fails.
Hosts that omit the booking composition return `404` for this route.

The all-local profile can use the process-local repository. The Firestore
adapter takes separate server-supplied encryption and index keys. It binds
encrypted records to their organization, record type, reference and
deployment collection. Document IDs come from a keyed digest. One
transaction checks the booking and slot and commits any changes together.
The trusted scheduling operation can initialize an exact booking and hold
pair. Duplicate initialization cannot replace either record. The emulator
journey exercises two Gateway workers, fresh clients after Gateway restart,
tenant isolation and rejection of ciphertext copied to a different record.

The public organization catalog retains its existing responsibilities.
Deployed identity and capability composition, key custody, discovery,
creating and moving holds from the scheduling UI, and governed notifications
remain separate workflow requirements.

## Reusable existing-employee entry

The portal may reuse the neutral existing-professional screen used by other
domains: scan or upload a signed credential QR, or enter one DID/URN plus the
organization sector manually. The presentation returns only a credential or a
routing hint and never grants authority.

The trusted Antifraud backend verifies signature, issuer trust, credential
status, employee binding and jurisdiction, then extracts the active employee
reference from the governed W3C credential and its protected JSON:API primary
document containing Schema.org resources. A health or veterinary host may use
the same screen with an SHC/FHIR adapter, but that adapter is not part of this
gateway. The employee invitation remains a temporary activation artifact, the
professional credential remains reusable evidence and DCR remains a separate
per-device registration.

## Confidential PDF verification

See [document and invoice product acceptance](DOCUMENT_PRODUCT_ACCEPTANCE.md)
for the new product journeys and their OWASP evidence requirements.


A server composing the gateway handler may supply `pdfSignatureTrust` with
its trusted PEM anchors. Authorized artifact submissions
continue to use the existing Schema.org graph and DIDComm binary contract.
The artifact endpoint returns `pdfVerification` for PDFs after checking the
submitted digest and before storing the sealed bytes. The report identifies
the exact file and the revisions and certificates covered by CMS verification.
Revocation and authority to represent an organization require their own
verification policy. The report is returned to the authorized uploader and
does not amend ledger state or assert organization authority.

## Completion condition

The gateway remains a scaffold until automated journeys prove:

1. people route to `identity-global` and education organizations and their
   employees route to `identity-<zone>`;
2. education qualification evidence routes to the exact
   `qualification-education-<zone>` channel;
3. callers cannot choose or override a channel or smart contract;
4. organization, assignment, department, group and subject-policy
   mismatches fail closed;
5. confidential claims are encrypted and searchable values are protected;
6. the same identifier on two channels does not imply shared state;
7. a local-network write returns a real transaction identifier and is read back
   through the public API after restart; and
8. the controller portal completes employee identity, age-over and
   employer qualification-evidence workflows through its backend and
   high-level SDK with authoritative state after reload.

The qualification journey additionally remains incomplete until automated
tests prove all of these paths:

1. a participating issuer is resolved by legal identifier and jurisdiction,
   receives one signed confirmation request and can confirm, reject or revoke
   only evidence addressed to it;
2. a known non-participating issuer produces an
   `awaiting-issuer-onboarding` employer attestation without fabricated tenant
   authority, and the reference appears in its inbox after verified onboarding;
3. a verified wallet credential creates a separate issuer-proof anchor only
   after signature, trust, status, holder-binding and policy checks succeed;
4. an issuer can retrieve addressed references through its own host, which
   performs exact authenticated discovery against peer-host local indexes
   across zones without listing channels or exposing unrelated evidence;
5. lost messages can be recovered from the addressed index without treating
   that index as authoritative qualification state; and
6. the real local controller portal, backend, high-level SDK and gateway complete the
   journey against the in-memory network adapter before any local-network
   Fabric proof is claimed.

The existing isolated React component tests, callback-based editor fixtures
and mocked portal routes do not satisfy these conditions.

Animal qualification and invoice tests are explicitly excluded from this MVP.
Unit tests, mocks, screenshots, HTTP success or configured channel names are
not completion evidence for the education journey.
