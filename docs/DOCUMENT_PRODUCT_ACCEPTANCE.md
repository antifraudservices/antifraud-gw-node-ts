# Document and invoice product acceptance

This register sets the conditions for releasing Personal and Professional
document exchange. The first composed journey starts with a supplier invoice
added by an authorized employee, followed by access from the accounting firm's
real ERP client and denial after grant withdrawal. Personal uses the same
index and grant mechanisms for an individual controller.

## Parallel delivery tracks

| Track | Work in progress | Independent acceptance gate |
| --- | --- | --- |
| Document intake and taxonomy | Map existing sections and locate the prior investor taxonomy. Preserve original files and approved external links. | An authorized actor retrieves the exact version after reopening the index. |
| Invoice and ERP | Compose workforce, customer grants and a real external client around protected artifacts. Preserve invoice and fulfillment references. | A new invoice appears in the accountant's workflow, with exact PDF, no duplicate draft and denial after grant withdrawal. |
| Agreements and issuer proofs | Use the shared manifest, managed signing and detached proof interfaces. Prove independent and ordered signatures separately. | Original version, actor purpose and required issuer or signatures verify, including incorrect versions and missing proofs. |
| Education and booklets | Preserve the existing education credential flow and add the shared evidence and verification experience to the collection. | An issued qualification and its source are verifiable, including through a portable booklet. |
| Offline and Expo | Reuse neutral storage, scan and verification code. Prove offline trust handling separately on supported native builds. | A cold start without network verifies the retained original and paper annex with an applicable trust snapshot. |
| Security and release evidence | Track ASVS, mobile MASVS and lifecycle acceptance for the exact candidate, with evidence from each surface. | No applicable control is silently skipped. Complete local acceptance, the applicable Fabric boundary and Test Network before promotion. |

These tracks proceed concurrently wherever their dependencies permit.
An open partner registration, taxonomy source or mobile device gate does
not stall independent Gateway, proof transport or policy work. Shared
interfaces still close in dependency order. Each track preserves its own
acceptance criteria and evidence state.

## Document and proof model

Use the existing claims-first JSON:API primary document with Schema.org
`DigitalDocument` and `MediaObject` and the governed DIDComm attachment
transport. A section is an approved classification and data-access boundary.
An invoice is a business document type with its own structured information and
lifecycle. Keep the issuer's original PDF, XML or other file immutable. Use
separate references for the logical document, exact version, transport file
and each proof. Link alternative encodings in an immutable manifest with a
digest per file. A correction or credit note has its own identity and
references the earlier document. Preserve issuer, source provenance and version.

For an invoice with a PDF and a Universal Business Language (UBL) XML file,
the manifest is a small record that identifies the invoice version and the
digital fingerprint of each file. The organization signs that record.
Verification checks the signature and compares each original file with its
recorded fingerprint. The application handles the manifest as part of
verification. The invoice recipient can use the original file and the
verification package, including the printed QR codes when available.

Resolve existing document classifications before adding section identifiers.
The prior investor document classification remains an input to locate and
validate. Local repository and filename searches have not located its
authoritative source. Preserve its terms and map them to reusable sections
once verified. Do not substitute an invented startup classification or claim
coverage for that source. Keep existing education credential classifications.

For an external copy, keep the original issuer and the authorized provider
reference. A shared link is a locator. Retrieve bytes only through an approved
provider integration under the applicable credentials and grant. Probe no
arbitrary destinations from the gateway and store no logins or tokens in the
index. Establish or validate the reference digest against the authorized
source, then recalculate it when serving the exact version. Distinguish
unavailable source, changed bytes, absence of an issuer proof and invalid
issuer proof. Integrity of an uploaded file establishes the bytes registered
by the uploader. Issuer authenticity is a separate verification.

Where the proof profile uses a verifiable credential, the subject identifier
may reference the immutable document version. Use the required credential
fields and issuer binding for the selected profile. For multiple principals,
independently issued attestations can reference the same version. A governed
multi-proof envelope may use an independent proof set for unordered signatures
or a proof chain for required countersignature order. Bind proof purpose
and service context as well as version, key and signing authority. The
organization is the issuer when policy requires an organizational signature.
Record the authorized human approval or delegated workflow as a separate
audit fact. A native signed PDF can be preserved and verified with its
existing embedded proof. An Antifraud detached proof is stored separately
and covers the original bytes through the signed manifest.

The shared detached proof transport carries RFC 7797 JSON Web Signatures in
numbered decimal QR chunks. The compressed and Base45-encoded card profile is
a different carrier for a signed card. For the proposed offline annex, keep
the exact manifest, original digital file and the approved key and trust
snapshot available to the verifier. Each required ML-DSA-65 proof can be
rendered as two version 33-L labels for the tested fixture. Retest actual
metadata and camera scans. A paper copy alone cannot establish a digital
file's exact bytes. Offline verification reports the freshness of its trust
and revocation snapshot. The proposed commercial ledger profile would hold
a privacy-minimized integrity anchor and proof references. The current
commercial implementation keeps contracts, invoices, document digests and
proof bodies in protected storage. A digest alone provides neither
availability nor trusted issuer identity.

[UBL 2.3](https://docs.oasis-open.org/ubl/os-UBL-2.3/UBL-2.3.html) ·
[W3C Data Integrity](https://www.w3.org/TR/vc-data-integrity/) ·
[Detached JWS](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F) ·
[Unencoded JWS payload](https://www.rfc-editor.org/rfc/rfc7797.html) ·
[NIST ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## Release journeys

| Journey | Observable acceptance |
| --- | --- |
| Intake and classification | An owner or authorized employee uploads or links the original, classifies it in an approved section and retrieves the exact version after a fresh session. File limits, content restrictions, provenance and source access apply before publication. |
| Invoice to an ERP | A new supplier invoice is saved in the source index. A verified accounting firm and its approved employee or separately authorized connector read only the permitted fields and file. A real ERP client creates one draft where allowed. A repeated import does not duplicate it. An unrelated organization and an unassigned employee are denied. After withdrawal, the same client cannot discover or download it. |
| Fulfillment and invoicing | Link a dispatch or delivery note to the separate receipt or proof of delivery where used. For a service, link a service completion or acceptance record where the transaction requires one. Link the applicable records from the invoice and verify the invoice issuer's organization proof. A service agreement establishes agreed terms and has its own signature policy. |
| Missed appointment fee | When the clinic's applicable terms allow a fee, a human or veterinary clinic can issue a commercial invoice for a missed in-person or virtual appointment. Link the appointment and applicable terms. The appointment has no encounter. The invoice can carry a zero or positive amount in the applicable currency. A zero invoice requires no payment. This proposed case requires dedicated implementation and acceptance. |
| Signed agreement | Two authorized parties sign the same immutable version. An altered version, a wrong issuer, or a missing mandatory signature fails acceptance. Where ordering is required, a countersignature references its predecessor. Printed annex testing includes complete, missing and mismatched QR sets. |
| Education and international booklets | A training provider or educational institution signs a completion or qualification credential. The recipient can verify the original PDF and any structured credential, with exact versions and issuer provenance. A booklet assembles selected verified records under the owner's disclosure rules. It does not replace source records or their signatures. |
| Reconstruct and promote | Read the same state after service restart. For a Fabric-backed release, record the real transaction reference and authoritative readback. Repeat the applicable positive and denial paths on the exact Test Network candidate before production promotion. |

### Settlement of an adjudicated invoice

The optional document service source `invoiceSettlements` enables the
compatibility GET at `/v1/document-index/invoice-settlements/{invoiceReference}`
with `invoice:settlement:read`. It also enables the separately authorized
POST at that path with `invoice:settlement:record`. The POST accepts only
`receiptReference`.
Both operations accept one `version` query parameter carrying the exact
signed manifest content identifier. The Gateway passes it to the billing
authority and checks the returned binding before reading a provider receipt.
A different version returns the same unavailable response as an inaccessible
invoice. Existing callers without a version use the billing authority's
current selection and exact signed original and receipt checks.
The configured source supplies Firestore, protected index keys, a collection
prefix and an authority for the current actor, final adjudication and
provider receipt. The authority resolves the final decision against the exact
clinic PDF in the recipient's index, with separate read and record authority.
The Gateway opens that indexed original and verifies its proof using the
current issuer trust. The issuer, invoice reference and signed manifest
version must match the adjudication before the Gateway requests a provider
receipt. Antifraud uses commercial references. The clinical or payer adapter
owns its native data format and authorization. Amounts are integers in the
selected currency's minor unit. Actor and authority are rechecked during the
operation. Replies are private and non-cacheable.

Direct payment records approved insurer-to-provider and owner-to-provider
amounts. Reimbursement records the owner-to-provider payment against the
invoice and an insurer-to-owner transfer against the reimbursement
balance. The clinic balance is settled by payments to the clinic.
The response includes `invoiceTotalMinor`, `ownerResponsibilityMinor` and
`insurerResponsibilityMinor` from the final adjudication. It also includes
`ownerPayableToClinicMinor` and `insurerPayableToClinicMinor` for the
outstanding amounts. In reimbursement mode the owner can owe the clinic
the full invoice upfront even when the adjudicated owner responsibility is
lower. The separate `ownerReimbursementBalanceMinor` tracks the amount
the insurer still owes the owner. The existing `invoiceBalanceMinor`
remains the total outstanding to the clinic.
Receipt retries preserve identity and amount. A changed verified receipt,
over-allocation or a premature reimbursement causes a conflict. Pending
transfers cannot settle an amount. The encrypted index preserves the receipts
across independent clients. A revised invoice version has independent state.

The [local veterinary test](../test/firestore-invoice-settlement.emulator.mjs)
uses clinic-signed synthetic PDF and UBL files, pre-established adjudications
and simulated provider receipts. It verifies both payment modes through the
configured Gateway and protected Firestore storage, including a split
allocation, an all-owner deductible case and a fully covered invoice when
the out-of-pocket maximum has been reached. If the authority cannot provide
the final adjudication, the settlement is unavailable and the independently
authorized holder can still download the verified PDF. The holder and the
professional recover the same exact PDF using independently admitted OAuth
access tokens. A second tenant with the same organization reference is denied.
Withdrawing the professional disclosure leaves the holder's access available.
Revoking the holder's token then blocks both download and settlement access.
A changed PDF, another invoice, another owner index, a changed adjudication
version or withdrawn issuer trust blocks access to the affected settlement.
Connecting a partner payment feed and proving the full Professional browser
journey remain separate acceptance steps.

### Human emergency adjudication matrix

The local test submits four independent synthetic Claims through the same
Professional billing executable. The reimbursement case uses the human
emergency Task read back from the Gateway after care started during the
browser test's payer outage. The coinsurance, deductible and out-of-pocket
maximum cases use separate synthetic encounter and patient references.
The worker reads each Encounter from an HTTPS EHR fixture, withholds
submission while the Encounter is open and recovers the same committed
Claim receipt on retry. The payer issues the versioned response for the
exact Claim. The billing authority binds that decision to the exact
clinic-signed invoice in the recipient's index.

| USD 100 example | Patient responsibility | Insurer responsibility | Expected settlement |
| --- | ---: | ---: | --- |
| Coinsurance | USD 20 | USD 80 | The patient and insurer separately pay the clinic. |
| Deductible | USD 100 | USD 0 | The patient pays the clinic. An insurer receipt cannot settle the invoice. |
| Out-of-pocket maximum reached | USD 0 | USD 100 | The insurer pays the clinic. A patient receipt cannot settle the invoice. |
| Owner reimbursement | USD 20 | USD 80 | The patient pays the clinic USD 100. The insurer reimburses the patient USD 80 separately. |

The payer fixture supplies each final amount. The Gateway does not derive
these allocations from the eligibility balances. An unavailable payer
withholds all four settlements and leaves a separately authorized original
readable. Both Connect Health handlers recover the reimbursed original and
its separate, unsigned FHIR R4 and R5 projections. They use registered
encrypted Communications to obtain the invoice evidence. The settlement
summary uses its separately authorized route. This run uses synthetic payer
and payment evidence. [Gateway and payer composition](../test/firestore-invoice-settlement.emulator.mjs)

The receipt-binding regression repeated the four human allocations with
published SOS Node SDK 0.11.2, Antifraud Node SDK 0.14.0 and FHIR Data Utils
0.8.8. It recovered the signed original and unsigned projections through the
two actual portal handlers and refused the reused receipt through registered
encrypted POST. This repeat used synthetic encounter references in the
local EHR and payer harness.

### Registered settlement reads

Set `invoiceCommunications.settlements: true` in the trusted document
service source after its readers use the registered transport. The Gateway
requires the configured settlement manager and a current source access token
with the `invoice:settlement:read` scope and matching workforce capability.
A delegated original download grant or an invoice read scope cannot authorize
the balance. The existing proof and settlement authority must both confirm
the exact indexed PDF, signed invoice version and current adjudication.

Submit `read-invoice-settlement` through the registered Communications
endpoint and fetch its reply through the same encrypted POST result
endpoint. The JSON:API operation document uses type `Invoice`, the exact
invoice reference as its ID, and `meta.manifestVersion` as the signed manifest
content ID. `meta.request` contains method `GET` and the operation name.
The read does not accept an invoice version inferred from another record,
unrelated metadata or original file attachments. A settlement batch can
contain up to 25 settlement reads. Each result identifies its Communication
and contains the authorized totals. Provider receipt references and the
adjudication reference stay with the billing authority.

With this setting the direct settlement GET returns 404. The result POST
rechecks the live admitted assignment, registered custody, invoice evidence
and settlement before releasing a saved reply. A changed allocation,
unavailable payer or revoked credential can make a previous result
unavailable. An exact retry does not apply any payment. Configure the shared
SDK's `resolveSettlementCommunication` deployment authority for the portal's
separately authorized settlement selection. A profile with this resolver
does not fall back to the compatibility GET. [Encrypted settlement composition](../test/firestore-invoice-settlement.emulator.mjs)

### Registered settlement receipt recording

Set `invoiceCommunications.receiptRecording: true` when the recording
worker uses registered custody. The Gateway requires the authoritative
settlement manager and an active source enrollment with
`invoice:settlement:record`. It then denies direct settlement POST. A
separate `invoice:settlement:read` permission is required for ordinary balance
reads.

Submit one `Invoice` operation named `record-invoice-settlement-receipt`
with logical method `POST`, the invoice reference as its ID, and
`meta.manifestVersion` and `meta.receiptReference`. The HTTP transport uses
registered encrypted POST for submit and result. The source sends an opaque
provider receipt reference. The manager obtains the amount, currency,
participants and final status from the authorized provider, then binds them
to the signed invoice version and current adjudication. It records the
receipt and verifies durable readback. A repeated request cannot add the
transfer again.

Use provider-qualified receipt references. Within the owner's index, the
first verified use fixes the receipt to one signed invoice version,
adjudication and transfer. The settlement update and receipt binding commit
in the same protected transaction. A second invoice using that receipt
receives a conflict even if a provider responds with the second invoice's
details. The first write for an existing owner indexes their recorded
transfers before accepting new ones. When upgrading an existing settlement
source, move its writers to the receipt-binding version together so that every
new transfer participates in the same transaction.

The result operation reads the already committed receipt and verifies the
provider and current assignment again. It performs no recording. The
encrypted reply reports `receiptRecorded` and the authorized settlement
totals. The provider receipt and adjudication references stay private. A
changed receipt, unavailable provider or revoked enrollment withholds the
reply. A recording job contains one operation and cannot partially commit a
mixed batch. The local reimbursement test proves the configured Gateway
path, including concurrent identical submissions and provider readback.

Set `ANTIFRAUD_TEST_HEALTH_SETTLEMENT_WORKER=true` with the recording-capable
Node SDK and the Professional source checkout that includes
`scripts/professional-settlement-receipt.cjs`. This runs that executable
twice as fresh processes against the real HTTPS Gateway and the same
protected settlement store. The billing job selects the owner payment and
reuses the same provider receipt across both processes. The Gateway reads
back one stored receipt. A different or withdrawn job sends no request.
The trace accepts only the registered submit and result POST routes. The
insurer reimbursement then exercises the same Gateway's exact sealed
request retry. The worker and receipt provider are tested with synthetic
approval and settlement data. [Registered receipt composition](../test/firestore-invoice-settlement.emulator.mjs)

### United States payer interoperability boundaries

HL7 Da Vinci publishes guides for exchanging information between health care
providers and insurers in the United States using Fast Healthcare Interoperability
Resources (FHIR). The guides answer different questions in the care and billing
journey.

| Guide | Question it answers |
| --- | --- |
| Coverage Requirements Discovery (CRD) | When a clinician orders a service, what does the patient's plan require for that service? The insurer may indicate that prior authorization or additional information is needed. |
| Documentation Templates and Rules (DTR) | What evidence does the insurer ask for, and how does the clinic provide it? The clinic can use the insurer's questionnaire and fill applicable answers from the clinical record. |
| Prior Authorization Support (PAS) | How does the clinic submit a prior authorization request or check its status? The insurer can return a pending or completed decision. |
| Patient Cost Transparency (PCT) | What might scheduled or expected care cost? The clinic can prepare a good faith estimate, and an insurer can use it to provide an advance explanation of estimated benefits. |
| Payer Data Exchange (PDex) | How can authorized recipients obtain records held by a health plan? For example, a provider can obtain available clinical history, or a new insurer can receive permitted data when a member changes plans. |

In the emergency journey, the clinician can begin care while the coverage or
authorization inquiry is pending or unavailable. After the encounter, the
clinic submits a claim and the insurer adjudicates it to determine each party's
responsibility. Antifraud delivers the verified clinic invoice. A separate
receipt records actual payment to the clinic or reimbursement to the patient.

For care during travel, the reimbursement demonstration starts with the
patient paying the clinic and receiving the original invoice and payment
receipt. The insurer determines the eligible amount under the policy.
Record the insurer's decision and the reimbursement as separate records.
A payment by the insurer directly to the clinic follows its own route.
The clinic or payer may record the cost of fully covered care even when
the patient owes zero and receives no invoice. Preserve whatever source
document was actually issued.
[CDC travel reimbursement guidance](https://www.cdc.gov/yellow-book/hcp/health-care-abroad/travel-insurance.html)
[CMS explanation of benefits](https://www.cms.gov/initiatives/your-patient-rights/medical-bill-rights/get-help/guides-resources/read-explanation-benefits)

The clinical Task records that care started under the assigned responder.
Eligibility and prior authorization are separate reads. A payer outage or
a pending prior authorization leaves the transition to in-progress
available. Billing uses the finalized Encounter, a submitted Claim and
the payer's versioned ClaimResponse. Antifraud retains the clinic-signed
original invoice and applies independent payment receipts to the exact
adjudicated version. The Gateway reconciles the payer's invoice total
and currency with the payable amount declared in the exact signed UBL.
A discrepancy withholds the settlement and blocks any receipt lookup.
The authorized recipient can still retrieve the signed invoice.

| Boundary | Current scope and remaining acceptance |
| --- | --- |
| Coverage eligibility | The local browser sends FHIR coverage eligibility to a synthetic enrolled payer and presents the returned deductible, coinsurance and out-of-pocket data. The balances are payer-reported and carry no adjudicated payment amount. |
| Coverage Requirements Discovery (CRD) | The SOS Node SDK at `f2cf200` exercises the Da Vinci CRD 2.2.1 CDS Hooks order-sign request against a local payer fixture. It binds the reply to one R4 draft ServiceRequest, the encounter and its primary coverage. The real local CH Professional browser exercised the assigned Task with a synthetic payer, withheld the result after revocation, and read the persisted start of care during a payer outage. Provider enrollment, deployed acceptance and use of the assertion in later workflows remain to be tested. [HL7 CRD supported hooks](https://hl7.org/fhir/us/davinci-crd/2.2.1/en/hooks.html) |
| Documentation Templates and Rules (DTR) | When the payer requests additional documentation, its DTR workflow uses computable questionnaires. Local browser acceptance hands the questionnaire and initial in-progress response to the enrolled synthetic clinical system. Completing and submitting the documentation is a separate step. [HL7 DTR guide](https://hl7.org/fhir/us/davinci-dtr/) |
| Prior Authorization Support (PAS) | The paired local Connect Health browser exercised both inquiry and single-service submission through the Professional BFF with SOS Node SDK 0.12.1 from `0ae133be`. Care began during a payer outage. The portal withheld submission before the clinical system completed the DTR response, then returned only the pending review status. The synthetic payer read back exactly one correlated request and the Gateway Task remained in progress. Partner enrollment and deployed acceptance remain open. The ordinary claim and its adjudication follow their own workflow. [HL7 PAS inquiry](https://hl7.org/fhir/us/davinci-pas/en/OperationDefinition-Claim-inquiry.html) |
| Patient Cost Transparency (PCT) | Use the estimate workflow when applicable to the selected service. A good faith estimate and advanced explanation of benefits belong to that workflow. The signed invoice and its settlement are separate records. [HL7 PCT guide](https://hl7.org/fhir/us/davinci-pct/en/index.html) |
| Payer Data Exchange (PDex) | Provider or payer access to member data follows its own enrolled API and purpose. The local eligibility, claim and invoice fixtures do not exercise a PDex API. [HL7 PDex guide](https://hl7.org/fhir/us/davinci-pdex/) |

### Veterinary demonstration in PetChain

Use the PetChain flavour of Connect Health Personal for the owner and the
veterinary workflow in Connect Health Professional for the clinic. The
clinical encounter and any disclosures stay in the health data space.
Antifraud holds the signed clinic invoice in the owner's commercial index
and tracks payment against its exact version. Continue care when coverage or
the payer is unavailable.

For the first demonstration, use the locally verified reimbursement path:

1. In PetChain, open **Clinic invoices** from Home and select the invoice.
   Download the exact original PDF issued by the clinic. The demonstration
   starts with a synthetic invoice already indexed by the Gateway.
2. Show the settled clinic balance on a USD 100 invoice while the separate
   USD 80 reimbursement is pending. After the synthetic payer confirms its
   transfer, refresh and show the confirmed reimbursement. The USD 20
   difference is the owner's final cost in this example.
3. End the holder session and try opening the invoice list and payment
   details again. The Gateway withholds both.

The [local browser evidence](security/ASVS_DOCUMENT_RELEASE.md) covers this
holder workflow. Direct payment to the clinic is also verified at the local
Gateway boundary. A partner pilot must repeat the chosen path with the
insurer's authorized sandbox, approved coverage and receipt access, and real
portal authorities. A listing by a verified insurer can introduce the product
to owners. A listing alone supplies no access to the pet's care records,
invoice or payment details.

### Authorized access and delivered copies

A buyer can file a supplier invoice in the buyer's organization index or
link the exact version held by an approved provider. A linked original
stays at the provider. A verified accountant approved for that invoice
can view it or download a copy. An approved accounting installation may
retain the file it imports with the purchase draft. Withdrawal stops
later Gateway retrieval. A copy already imported follows the recipient's
retention policy. The MVP uses one file-retrieval permission.

For an addressed document delivery, a sender can include the exact file as
a protected attachment. The primary JSON:API document describes the
document, its version and the attachment reference. DIDComm carries the
file bytes, or a protected reference to them, in `attachments[]`.
The Gateway files an accepted delivery in the addressed recipient's
index. This is separate from restoring a backup. The invoice intake adapter at
`POST /v1/didcomm/invoice-intake` receives one PDF or UBL XML
representation from the existing Node SDK transport, either as an inline
copy or as a protected provider link. The inline PDF original can be up to
2 MiB when the sending client allows that size. The envelope for inline XML
and provider links remains limited to 1 MiB including JSON overhead. The
original at an approved provider follows that provider path's content limit. The trusted deployment source
resolves the sending organization, the named recipient and the service
assignment authorized to file that kind of original. The named recipient
must match the resolved destination. The directory mode authenticates the
sender independently of the recipient. The same sender credential can
file to different verified recipients. The endpoint does not ask the
buyer to approve the sender or the individual invoice. The deployed
directory for verified organizations and recipients still requires live
acceptance evidence.
The Gateway applies the normal upload and invoice rules, then returns
a delivery receipt after writing the index entry. For a delivered copy,
the exact bytes go into the recipient's protected storage. For a
delivered link, the original stays with the provider.
A reattempt of the same message can complete an interrupted write or
recover the same receipt. A different document in that message is
rejected. The receipt binds the sender, destination and document
reference. The protected record also stores the delivery kind, the
sending service when supplied by the verified admission, and the exact
recipient filing account and assignment. The audit fields are written
atomically with the receipt. A withdrawal detected before completion leaves no
completed delivery evidence. If a withdrawal is detected after the
receipt commit, the Gateway withholds the receipt. An exact authorized
retry preserves the original completion. Older receipts remain readable with their original fields.

For a professional sandbox licence purchase, the sender may follow the PDF
and UBL deliveries with a single inline JSON checkout receipt of at most
4 KiB. The receipt is a DigitalDocument under the same invoice-set manifest.
The Gateway must recover both completed originals for the same sender
service and recipient and recalculate the set reference from the parties,
invoice reference and exact original content IDs. It retains the receipt
bytes as a separate confidential artifact and records the two original
identifiers in the protected delivery index. The authorized recipient can
recover the file by its content identifier with its existing private
artifact permission. The protected exact-pair index resolves the receipt
after completed delivery. An authorized retry repairs an interrupted index
write without replacing the first completed delivery.

A registered accounting installation retrieves the checkout receipt with an
encrypted `read-disclosed-invoice-chunk` operation for `checkout-receipt`, pinned
to the verified manifest version and both current grants. The PDF and UBL must
verify as the two originals of the same signed invoice. The Gateway reads
the linked exact receipt and checks the invoice reference, current proof
and both permissions before returning the file. The receipt remains independent
of the invoice proof. This delivery records evidence from the admitted issuer.
Payment-provider confirmation and ERP import remain separate checks.

An authorized audit or recovery component can use the protected
repository's `readCompleted` method with the exact tenant, recipient,
sender and message scope. The receipt sent to the supplier does not
expose the filing assignment. Neither the file, the credentials nor the
provider's URL goes into the completion record. Issuer signatures still
have their own verification path.

Browser run `261228-utc-050413` checked six protected completion
records from the two portals. Each buyer received a PDF attachment,
a UBL XML attachment and an approved ERPNext link. Withdrawal before
completion left no completed record. The trusted reader recovered
the same evidence after Gateway restarts. The raw Firestore rows
did not expose the bearer credential, sender or filing assignment.
ERPNext continued to enforce its separate accounting grant.

The sending service must retain the technical authority for the
representation it is delivering. The Gateway rechecks inline write permission after admission
and before indexing and returning a receipt. For a protected link, it
rechecks link registration permission and the exact locator mapping
after fetching the original, before binding it and again before indexing.
A withdrawal detected before a protected write prevents that write. A
pending delivery can be retried after the same authority is restored.

The supplier's Node SDK worker can deliver the exact private PDF from an
already submitted ERPNext Sales Invoice by explicitly approved reference or
inline. Browser run `261228-utc-053241` used the verified local HTTPS Gateway
edge and real ERPNext records with separately enrolled supplier and buyer
assignments. Both buyers downloaded the exact linked original from their
portal. A fresh worker repeated each dispatch and recovered its original
Gateway receipt. The additional Personal inline case proved quota denial
before new admission, recovered the same receipt on retry and downloaded the
original bytes in the browser. The same run checked one accounting draft per
buyer and withdrawal of standing access. The annex proofs verified from
300 DPI rasters. The preceding 200 DPI run missed a code in a newly issued
annex. The run used synthetic identities and Firestore emulation.

The MVP policy is to accept an addressed invoice from a verified issuing
organization without asking the buyer for prior manual approval. Filing
a document records its receipt, issuer and version. The buyer separately
decides whether to accept a delivery, dispute an invoice or pay it. The
buyer's approval for an accounting firm or installation to read the
index is a separate operation. A section can adopt a relationship rule
for a particular notification channel. How a contract or other evidence
establishes that relationship remains a policy decision for that channel.

The local browser run `261228-utc-031553` removed the inline permission
during upload admission and the link permission during an ERPNext
provider read. The SDK received no receipt, and the recipient's
index and protected storage had no new original or link. Restoring
each exact permission let the original delivery finish for both
Personal and Professional. Each buyer reopened the exact originals,
and the accounting flow completed in local ERPNext with laboratory
enrollment and emulated Firestore.

The optional configured source supplies `addressableInvoiceIntake` and
a protected receipt repository. For the directory mode supply
`directory.authenticateVerifiedSender` and `directory.resolveVerifiedRecipient`.
The first callback checks the current data-space admission of the sender
credential and returns its canonical sender reference and its inline or
link operations. The second resolves the exact named person or
organization to a current receiving assignment. The destination is a
record address, so it grants no read access to the sender. The Gateway
matches the claimed sender and recipient against these trusted results,
rechecks the current authorities during filing, and derives the
organization and tenant from the receiving assignment. An unknown address,
a different resolved recipient, an inactive assignment or a lost operation
prevents completion. A deployment with fixed routes can supply the existing
`authenticate` callback instead. Configure one authentication mode.
The Gateway requires tenant-scoped artifact storage and the invoice index
before opening the route. The local sender test uses the existing
DIDComm attachment representation over an authenticated application
endpoint. Production partner enrollment and end-to-end DIDComm packing
remain separate gates. For linked attachments, a trusted source supplies
`resolveProviderLink` to map the exact protected locator and document
version to an enrolled provider and opaque document reference. The
Gateway verifies the Schema.org version and DIDComm hash agree and
resolves the original through that provider's current admission. The
message URL serves only as a lookup key for the approved connection.
Access to the indexed original ends when the provider
withdraws its admission. An unapproved mapping or a mismatch in the
provider version prevents the linked intake from completing.
The manual provider link registration remains available.

The `261228-utc-033554` browser acceptance run used one supplier
credential for two independently resolved buyers. The issuer check used
a local ICA service over HTTPS with laboratory evidence. Personal and
Professional each opened their own exact originals. The two accounting
connections completed the separate authorized ERPNext draft flow.
Firestore retained separate receipts and scoped originals. The emulator
also denied an unknown recipient, a different claimed sender and a
recipient assignment replaced during filing. A sender credential could
not retrieve the original from the buyer index.

In the local browser acceptance run, the sender delivered a PDF and a UBL
XML in separate messages to each test buyer. Personal and Professional
both opened and downloaded the delivered PDF from their own indexes.
The delivered invoice pair could be verified against its separately
registered issuer proof. The same local run then exercised the separate
ERPNext accounting route and withdrawal for a later supplier invoice.
A follow-up local run delivered the ERPNext-hosted supplier PDF by
protected reference. Both browser portals recovered the PDF from
the provider. The buyer's confidential file store held no copy. After
provider withdrawal, a Gateway restart still returned no original, and
reinstating the exact approval recovered the file. [DIDComm attachment format](https://identity.foundation/didcomm-messaging/spec/v2.1/#attachments)

### ERPNext installation mapping

The accounting worker uses the source organization and the verified UBL
projection to select the buyer Company, supplier, currency account, item
and unit from its installation profile. A missing or ambiguous mapping
halts before the destination request. The destination workflow prepares
an unpaid draft and keeps the exact private originals when authorized.
The [ERPNext example](../examples/erpnext/README.md#installation-mapping)
documents the installation settings.

The local mapping check used the SDK to project the exact original UBL
files archived from the Personal and Professional browser journeys. It
recovered their existing drafts through a TLS 1.3 connection to the real
local ERPNext sandbox. Both private originals matched byte for byte.
A different source organization, supplier identifier scheme or item unit
produced no ERP request. An unassigned ERP user could not read the draft or
the PDF. This follow-up was read-only at the destination. It did not
rerun fresh browser delivery or create another draft.

The fresh browser run recorded as `261228-utc-004808` exercised Personal
with a delivery receipt and Professional with a service acceptance. In
both cases the enrolled supplier signed the new invoice, the buyer approved
the fulfillment original, and the accounting client discovered and read
the two verified representations through its scoped Gateway connection.
The mapped worker created one unpaid Purchase Invoice draft for each
source invoice. Concurrent workers and a later retry recovered the same
draft and the two private attachments. ERPNext returned the exact PDF
and UBL and refused access to an unassigned ERP user. The same Gateway
credentials lost discovery and document access when the owner withdrew
the sharing rule.

The run used local Next.js portals, the configured Gateway, synthetic
enrollment, the Firestore emulator and real local ERPNext. The ERPNext
connection used the explicit loopback test profile. The TLS 1.3
readback is covered by the separate check above. The browser run does
not satisfy the cumulative clean release gate or prove production
enrollment.

With accounting supplier validation enabled, the Gateway checks the
identifier and scheme in the exact signed UBL against the current
directory entry for the verified issuer and buyer. Each accounting
proof must pass this check before the SDK presents an importable
invoice pair. The source keeps the association private. General
signature verification and offline export retain their existing scope.
Production requires an enrolled supplier directory and the released SDK.

The local browser run `261228-utc-005344` exercised both portals with the
candidate SDK parser and a fixture supplier directory. A different
approved supplier number and a withdrawn directory entry each prevented
ERPNext draft creation, even with the signed originals still present.
Restoring the exact entry allowed one unpaid draft with the verified
private originals for each portal. The fixture directory does not prove
enrollment or readback against the production identity directory.

The follow-up run `261228-utc-005948` used protected Firestore supplier
admissions in both portal journeys. A different approved supplier number
blocked accounting discovery. Withdrawing that approval and reopening the
Gateway with a new Firestore client kept the invoice unavailable to ERPNext.
Reapproving the exact supplier at the current revision restored import
and produced one unpaid draft and both private originals in each journey.
The independent Firestore test checks concurrent revisions, exact buyer
and issuer isolation, and denial when an approval is withdrawn during
identity lookup. The controller and verified identity directory still used
synthetic enrollment for these local checks.

The ICA browser run `261228-utc-010630` used the local standalone ICA
domain lookup over HTTPS, with the Canada and United States scopes
CA-BC and US-WA. The ICA runtime called a synthetic registry provider.
An inactive registration and a mismatched organization DID each
prevented ERPNext draft creation. Restoring the current verified identity
allowed the normal import, with one unpaid draft and both original
attachments in each portal. This establishes local interoperability
between the Gateway and ICA. The production registry and controller
evidence still require acceptance with an actually enrolled supplier.

The follow-up run `261228-utc-010831` repeated the two journeys with a
buyer-to-issuer configuration change during the live ICA lookup. Both
portals withheld the invoice when the binding changed in flight and
recovered import after the approved binding was restored.

### Declared billing and delivery dates

The Node SDK candidate projects calendar dates at the scope asserted by
the original UBL. Header periods and line periods are kept separately.
Actual delivery dates retain their invoice or line scope. The ERPNext
default mapping reads the supplier issue date into `bill_date` and maps
a declared due date separately. The exact original attachment preserves
each asserted date even if an installation has no corresponding custom
field for the period or delivery. Requested delivery dates do not stand
in for actual dates. The future contract and insurance eligibility rules
remain separate. [OASIS UBL Invoice 2.3](https://docs.oasis-open.org/ubl/os-UBL-2.3/mod/summary/reports/UBL-Invoice-2.3.html)

In local browser run `261228-utc-052122`, both portals used an exact UBL
with an invoice issued December 28, a period from November 23 to
December 20, a date of delivery on December 23 and a separate line
period. The Node worker preserved the projected dates and ERPNext read
back December 28 as the bill date in both drafts. Both private UBL
attachments matched the provided bytes. The same accounting grants
allowed import and yielded zero eligible imports after withdrawal.
The fixture UBL dates were synthetic and the SDK was an immutable
local package candidate.

### Declared invoice taxes and exact payable amount

The bounded CAD and USD profile checks document-level additive tax
subtotals by scheme and category, sums them in the invoice currency and
reconciles the line amounts and declared taxes to the payable amount.
The accounting installation assigns approved destination accounts. For an
ERPNext-hosted original, the seller's reader also requires an approved
mapping for every source tax account before returning the issued PDF.
The profile excludes line taxes, withholding, inclusive pricing and
currency conversion.

The local TLS run `261228-utc-011626` used a synthetic invoice with
independently verified post-quantum proof on the exact PDF and UBL. A
destination draft with ERPNext rounding applied was detected before either
original was attached. With rounding disabled for the import, ERPNext
returned a CAD 129.00 net amount, the two declared taxes totaling CAD
14.40, and the exact CAD 143.40 payable amount. A retry recovered the same
unpaid draft and private originals. An unknown tax account mapping kept the
worker from contacting the ERP.

The browser run `261228-utc-011921` repeated this with newly
submitted Sales Invoices in the real local ERPNext sandbox. For Personal
and Professional, the seller signed the issued PDF and reconciled UBL,
the buyer accepted delivery or service, and the approved accounting
connection imported the exact signed originals and taxes. Concurrent
workers and a later retry recovered one unpaid draft with no rounding
adjustment per invoice. Withdrawing the sharing rule denied subsequent
source access. The ICA registry and controller decisions were synthetic.
The real local ERPNext run used CAD. USD support was exercised in the
projection tests.

### Verified invoice payment extension

The ERPNext demonstration ends with the verified invoice and the buyer's
draft accounting record. A payment is a separate event against the existing
invoice. The buyer can use its existing payment system today. The proposed
Antifraud experience starts in the buyer's Billing chapter and returns the
receipt to the same invoice after confirmation. The buyer can open Antifraud
directly and avoid following a payment link sent by email or text.

For Antifraud's own professional licences, Antifraud would collect its own
sales through its merchant checkout. A separate integration is needed for
third-party invoices. First evaluate an online sandbox flow using Stripe
Connect direct charges on an onboarded supplier account. Map that account
to the verified issuing organization using a trusted server-side process.
Treat changes to the payout destination as separately authorized events.
The processor can collect an application fee where supported. The 0.3% and
0.7% scenarios are pricing hypotheses to evaluate against processing costs,
refunds and disputes. Neither rate is committed.

Before starting a payment, check current buyer authority, invoice version,
issuer, outstanding amount, currency and the approved payee account. Require
an explicit approval to pay. Reading or importing an invoice gives no
authority to move funds. Keep an idempotent payment reference and reconcile
the processor's verified event against the exact invoice version, amount,
currency and payee. A browser return alone cannot mark an invoice paid.
Record pending, confirmed, failed, refunded and disputed outcomes separately
from the original signed invoice. Link the receipt to the confirmed payment.

Accept the extension when an authorized buyer pays a verified supplier in a
real processor sandbox and reads the resulting receipt from the index. Prove
duplicate prevention, denial after access withdrawal before payment, payee or
amount mismatch, pending confirmation, and refund handling. Offline document
verification remains available with retained evidence. Payment authorization
and confirmation require the connected service. Ethereum is a candidate for
an optional payment adapter, subject to separate end-to-end validation and
its own readiness decision.

[Stripe Connect direct charges](https://docs.stripe.com/connect/direct-charges) ·
[Stripe Checkout payment confirmation](https://docs.stripe.com/checkout/fulfillment)


### Workforce qualifications across Connect Health and Antifraud

A human or veterinary care employer can review an employee's training
certificate as part of workforce management. The education provider,
regulator or other authorized issuer owns its credential. The employer
can attest to the review it performed and preserve the source issuer and
exact evidence revision. Connect Health owns the care index and the
employee's authority to act within the care service. Antifraud owns the
education evidence and the employee's education collection. Sharing a
qualification with a care workflow requires a specific authorized presentation.

#### Existing components

- Antifraud Controller has an **Identity and qualification evidence**
  workspace. Under **Qualification evidence**, an authorized operator
  selects an active employee, provides the qualification classification,
  identifies the claimed issuer and supplies evidence for that exact
  qualification. The controller sends the employee reference and exact
  evidence content ID to the Gateway after confirming the employee record.
  The Gateway resolves the claimed issuer under its directory policy and
  records the employer evidence with its actual confirmation status.
  The file currently goes through the Demo attachment route and the
  issuer preview shown by the controller editor is a local fixture.
- Antifraud Professional has an **Issuer inbox** under **Work** for
  addressed qualification evidence. The authorized issuer can open the
  employer submission and send a confirmation or rejection decision.
  The Professional **Evidence task** has a preparation view. Reviewed
  wallet issuance still requires verified source proof and the separate
  wallet approval described below.
- Connect Health Professional has configurable wallet offers and
  presentation requests for workforce credentials, including the
  employer qualification configuration. The existing occupation offer
  derives its claims from the registered workforce profile. Qualification
  issuance uses separate reviewed evidence and issuer configuration.
  The Antifraud Gateway's reviewed wallet approval binds active employment,
  the registered holder and wallet key, the exact reviewed evidence and a
  verified issuer proof before approving issuance.
- Antifraud Personal and Professional list and export authorized
  education credentials through **Education booklet** in **Documents**,
  using the verified holder and exact credential versions. The local
  portal proof provisions issuer evidence and holder enrollment with
  fixtures. The handoff from a care employer's reviewed wallet offer to
  the employee's Antifraud Personal collection still requires an
  integrated acceptance run with those components connected.

#### Identity, wallet and handoff

The employer reviews an accepted legal identifier under the applicable
identity policy. Its issuing jurisdiction, identifier type and current
evidence are part of that review. Examples include a passport, driver's
licence, national identity document or an accepted residency or work
authorization document. Email and telephone numbers serve as contact or
account attributes. The person's protected identity reference connects
the employee record to the authorized holder and their wallet enrollment.
In the identity evidence route, the content ID checks the bytes of a
protected attachment and the ledger anchor carries protected references.
Use the approved identity resolution and holder binding to link the
person. A document content hash verifies those bytes, and a wallet public
key identifies a key whose control must be demonstrated.

The employer's care application can initiate a wallet offer for the
reviewed qualification. OpenID for Verifiable Credential Issuance
(OpenID4VCI) delivers the issuer-signed credential to the enrolled
wallet after the required approval and proof. The holder can then use
that credential in Antifraud Personal where the wallet and format are
supported. Reuse an already authorized wallet key when the credential
binding and issuer policy permit it. A different key requires the
issuer's supported binding or reissuance flow. The education collection
checks the exact credential version, subject, provenance and current
authorization before listing or exporting the record. OpenID for
Verifiable Presentations (OpenID4VP) lets the holder respond to a
verifier request with the relevant credential claims and proof of
control of the bound key. A booklet PDF and its QR proofs provide
document and issuer verification alongside the portable credential.

[OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) ·
[OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) ·
[Reviewed workforce wallet approval](ARCHITECTURE.md#reviewed-workforce-wallet-approval)


#### Employment history as a separate credential

Jira issue SP-17 tracks the
cross-product demonstration with
[Connect Health Professional](https://github.com/Fundacion-UNID/connect-health-professional-next/blob/main/docs/11-EMPLOYEE-LIFECYCLE.md#post-quantum-employment-and-training-credentials).

The personal Individual Organization UUID identifies the person's
account or index within its owning service. An employee UUID
identifies a workforce record within an employer. A person may have
several such records over time. Resolve each authorized relationship
from its employer-scoped employee reference to the personal holder
reference using verified identity evidence. Keep document numbers and
original identity evidence within their approved custody. A document
replacement can update identity evidence while preserving approved
historical links.

The wallet enrollment binds an approved key to that holder. Several
devices can have separately enrolled keys under one personal account.
The reviewed wallet authority currently records a SHA-256 JSON Web Key
thumbprint to identify the exact key it approved. Proof of possession
demonstrates control of the corresponding private key. This key
identifier and the document integrity hash have different roles.
Apply the credential profile's binding and reissuance rules when keys
are replaced or revoked. The first demonstration targets the Antifraud ML-DSA-65 proof profile,
with both QR parts for offline evidence verification. European Digital
Identity Wallet interoperability has its own acceptance check for the
exact credential format, proof algorithms and wallet used for the
exchange. ES512 uses P-521 and SHA-512 and can be tested separately for
the applicable EUDI profile. The published SMART Health Cards profile
uses ES256.

[SMART Health Cards Framework](https://smarthealth.cards/spec/) ·
[EUDI Wallet Unit Attestation algorithms](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md)

An employment history credential is an issuer-signed assertion by the
employer about a validated employment period. Record the
employer, employee relationship, start and end dates or current
status, applicable role, issuance date and credential status. The
employment contract and later amendments or termination can be linked
evidence. Keep those originals governed as confidential documents and
allow the holder to present just the dates and organization when the
verifier only needs that information. An employment contract and
evidence of actual employment represent distinct facts.

Historical issuance and verification use a reviewed employment record.
The separate workforce wallet approval checks active employment. The
employment issuer accepts a verified past relationship independently of
current employment or clinical permissions. A genuine departure closes
the period. A correction or withdrawal prevents new offline exports for the
old approval. An earlier status snapshot has its own signed validity
window. Acceptance of the combined history across production employer and
personal identity directories still requires verified multi-employer records,
wallet rotation and legal document replacement.

The shared verifier at `ea2a4ee` checked selected employment attestations
from two synthetic employers using both ML-DSA-65 QR parts and a signed
status snapshot for each exact version. It rejected a different holder,
altered dates, duplicate versions, a forged status signature, stale or
revoked status, and two versions of the same employer relationship.
An ended period retains its end date. An open period records the date
the employer observed it. The shared verifier returns only the employer,
period and verification timestamps.

The Gateway's local employment export recovers the exact committed proof
under the current employer, holder and device binding. It uses a separately
pinned status authority to sign a time-bounded snapshot for that version,
then checks the approval again before releasing the proof and PDF annex.
It can recover an issued proof without the employer signing service. It
refuses unsigned versions, a different wallet key, a superseded review or
an expired snapshot.

The shared SOS Firestore and PostgreSQL Vault adapters both reopened the
issued proof and verified the status. The Firestore run rendered A4 and
Letter annexes, decoded the two rasterized faces at 203 dpi and verified
the employment facts in a process with network access denied. One face
alone failed verification. Both runs used synthetic employer and wallet
enrollment and the packed shared data contract from `ea2a4ee`. The local
registered-wallet fixture also retrieved the package over HTTPS with
asynchronous encrypted POST requests. It verified exact reconstructed
bytes, replayed the same ciphertext result, and denied unscoped tokens,
a foreign wallet and reads after a correction. The Firestore and PostgreSQL
gates also installed the packed Node SDK 0.17.0 candidate and exercised
its same-origin BFF route over the authenticated HTTPS exchange. It verified that the package
contained the issued bytes and checked that a fresh BFF request was denied
after a correction. Run the integration with
`ANTIFRAUD_TEST_EMPLOYMENT_SDK_ENTRY` set to the absolute path to the installed
SDK's `dist/index.js` to exercise this boundary. Set
`ANTIFRAUD_TEST_EMPLOYMENT_PORTAL_ROOT` and
`ANTIFRAUD_TEST_PLAYWRIGHT_MODULE` to repeat the browser journey. Chromium
opened Documents in the real Personal portal using an enrolled synthetic
session, verified the exact signed evidence and downloaded the Letter PDF
byte for byte from the same-origin POST. A foreign wallet received a denial.
The browser exercised the Firestore Vault and the packed SDK candidate.
Cross-product employer issuance, wallet import and presentation, hosted
authority and physical print and camera acceptance remain open.
[Shared employment history contract](https://github.com/antifraudservices/antifraud-data-utils-ts/blob/ea2a4ee/README.md#employment-history-evidence)

[JSON Web Key Thumbprint, RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)

#### Local Fabric handoff to SOS Chain wallet issuance

On 2 January 2027 UTC an isolated Fabric peer committed a synthetic
employer's qualification and the training issuer's confirmation. The
configured Antifraud review authority verified the issuer's ML-DSA-65
proof, read the committed evidence and signed the exact SOS tenant
request over pinned local TLS. Firestore's emulator recorded the
one-use assertion and nonce reservations. The SOS review client from
local checkout `93257d63` verified the receipt. Its OpenID4VCI routes then offered and
issued an ML-DSA-65 credential after the test wallet proved control of
the enrolled key. The signed credential preserved the training
publisher and the holder's key binding. A different wallet key failed
redemption. A second offer was reserved
before revocation and rejected at the credential endpoint after the
revocation committed on the peer. This verifies outstanding-offer
revocation. Status verification of an already issued credential is a
separate lifecycle.

To reproduce this composition, start an isolated Firestore emulator and
run the [Fabric gate](#repeat-the-isolated-fabric-gate) with
`FIRESTORE_EMULATOR_HOST` pointing at the loopback emulator and
`ANTIFRAUD_TEST_REVIEWED_WALLET_SOS_MODULE` pointing at the absolute
path to a compiled SOS Gateway `build/services/ReviewedWalletAuthority.js`.
That checkout supplies its own built wallet routes and runtime dependencies.
Use the selected current checkout for the client, manager and issuer.
The employer, employee enrollment and training issuer are synthetic.

The extended run filed the exact SOS-issued SD-JWT inside a JSON
representation scoped to the synthetic holder's separate Personal
index. A trusted filing fixture linked it to a distinct document
manifest signed by the training issuer. An independently pinned
status authority signed the status for that exact manifest. A fresh
Firestore client reopened the protected filing. The real Antifraud
Personal browser downloaded the booklet and its A4 and US Letter
annexes using only encrypted Gateway POSTs. A sandboxed verifier
decoded both QR faces at 203 DPI and verified the exact original
offline. Supplying one face withheld verification. A different
holder could not retrieve the booklet, and the existing session
lost export access after the issuer committed revocation in Fabric.
A later signed status let the offline verifier recognize the
revocation in a saved copy.

The presentation run used SOS source `55a77f6f` (merged as `7edc6fd5`). It issued the qualification
with an ML-DSA-65 leaf certificate bound to the tenant signing key and its
HTTPS issuer URL. The same credential was presented with the enrolled key
and a fresh challenge through the real SOS wallet route and verifier SDK.
A local HTTPS relying-party fixture verified the issuer signature, the
pinned certificate and the training disclosure. SOS verified the holder
binding and consumed the successful result once. After the training issuer
revoked the qualification, the peer confirmed the revocation in block 5
on `qualification-education-na`. SOS rejected a second presentation that
had been prepared before the revocation. The local run also confirmed the
separate write on `identity-global`. The combined run followed the same
credential through the Personal browser and both offline printed formats,
A4 and US Letter at 203 DPI, before and after the same revocation.

Set `ANTIFRAUD_TEST_QUALIFICATION_PERSONAL_ROOT` to the Personal
checkout with its installed dependencies and
`ANTIFRAUD_TEST_PLAYWRIGHT_MODULE` to the absolute Playwright module
path to repeat the browser composition. On macOS set
`ANTIFRAUD_TEST_QUALIFICATION_PRINTED_QR=true` to rasterize and verify
the exported annexes with Poppler, Swift Vision and networking denied.
The demo uses an enrolled filing authority in the fixture. Wallet-driven
filing in the Personal application and compatibility with an external
wallet and verifier still require their own acceptance.

#### Acceptance across the two data spaces

1. Start with an active employee at a verified human or animal care
   organization. Review the exact identity evidence and record a training
   qualification with its source provider. Confirm the issuer and protect
   the original in its owning education index.
2. Use the configured workforce offer in Connect Health Professional.
   Prove that the approved holder redeems it with the enrolled wallet
   key and receives the actual issuer-signed credential.
3. Open the holder's Antifraud Personal education collection. Verify the
   visible credential's source issuer, subject, version and status.
   Export the selected credential and verify both the original and its
   issuer proof. Exercise a second employee with similar contact details
   and confirm isolation.
4. Present the qualification to a verifier using a fresh request and
   holder approval. Verify issuer trust, holder key, exact requested
   claims, expiration and status. Exercise a different wallet key, an
   expired or revoked credential and an unauthorized employer role.
   Confirm that employment, clinical roles and access to the care index
   remain governed by the care service's assignment and purpose.

### Education booklet verification

The reusable verifier preserves the existing qualification type,
classification and issuer references. An education booklet selects exact
credential versions for one holder. Each credential retains its original
PDF or structured record, issuer proof and a signed status specific to the
selected version. The holder's disclosure policy remains the authority for
which credentials may be collected and shared.

The local demonstration assembled a certificate and a training record from
two synthetic issuers. It used the existing Schema.org qualification
projection for the structured originals. A desktop process denied network
access read four QR codes from the booklet annex at 200 DPI and verified
both source PDF and JSON files for each record. It rejected a substituted
structured original, an incomplete collection and stale issuer status.
The hosted document Gateway lists the authenticated holder's available
education versions and exports the selected versions through registered,
encrypted DIDComm POST. The holder and subject come from the verified
assignment and its `education:export-booklet` permission. The Gateway
authorizes each version, recovers the exact originals, and verifies the
evidence against the configured issuer trust. It checks current per-version
disclosure and holder authorization again before returning a private reply.
A denied version fails the selection without returning a partial package.

The printable PDF shows one page per credential with its version and two
QR parts. Hosted profiles require encrypted listing, package downloads and
printable annex downloads before startup. The local test profile can
exercise the scanner and verifier through its direct route. The original
bytes and status snapshots stay in the booklet download. The offline
verifier uses that download with separately provisioned issuer trust. The
PDF response rechecks the holder and each selected permission after
rendering.
Browser run `261228-utc-023554` downloaded the private annex from each
portal and denied a withdrawn selection. A network-denied process read
both codes from each 250 DPI PDF raster and verified the selected original
documents against independently provisioned synthetic issuer trust.

The local configured Gateway and Firestore run used synthetic issuer
evidence and holder enrollment. It listed two records and exported only
the selected one. Denied tests covered another tenant, a caller-selected
subject, an unknown version and authorization withdrawn during
verification. A network-denied process reopened the actual downloaded
package and verified its PDF and structured original against the pinned
test authority. Verified production issuer and holder enrollment, native scans and Test
Network remain separate acceptance gates.

The Gateway also supports registered encrypted discovery when the document
authority enables `educationBookletList`. Submit a Communication to
`POST /v1/didcomm/communications` and read its sealed result through
`POST /v1/didcomm/communications/_result`. The single operation selects
`EducationBooklet/booklets`, `list-education-booklets`, and an optional
cursor. The holder and its independent education permission come from the
verified assignment. The registered mode refuses the direct Gateway GET
and rechecks the result under current disclosure before returning it. A
local HTTPS and Firestore emulator run verified encrypted discovery, denial
of a supplied subject or foreign tenant, and denial of an already prepared
reply after withdrawal. The packed Node SDK candidate and its reusable
BFF passed the same HTTPS path using registered custody, withheld entries
from a foreign session and produced no Gateway request when custody was
missing. For the printable annex, `educationBookletAnnex` enables
`read-education-booklet-annex` through the same encrypted POST routes.
The request selects an ordered list of exact credential versions, A4 or
US Letter, and a 32 KiB-aligned offset. Each slice reopens and verifies the
selection under the current holder. The SDK checks the selection and full
PDF digest before returning the complete file. Registered annex mode
refuses a direct printable request. The packaged SDK and Gateway test
verified both paper sizes and withheld the PDF after a holder withdrawal.
The registered JSON package profile uses `prepare-education-booklet-package`
and `read-education-booklet-package` through the same encrypted POST endpoints.
The Gateway stores the protected export and its slices in the host Vault and
ties them to the holder's assignment, client, enrollment and exact ordered
credential versions. The export cannot outlive the signed status snapshots.
The SDK checks the export handle and descriptor on every reply and releases
the package only after verifying the complete file digest. The packed SDK
and HTTPS Gateway test recovered an exact multi-slice JSON package through
the shared Firestore Vault and denied direct, foreign and withdrawn access.
Both portal browsers passed local acceptance with the packed Node SDK and the
shared configured BFF handler temporarily mounted in isolated portal
checkouts. Each browser listed the holder's education credentials,
downloaded the exact original in the JSON package and opened the A4 and US
Letter PDFs. The same route refused a foreign session and a copied selection
after withdrawal, and Gateway traffic used only the registered POST routes.
The deployed applications still require the published package and exact
consumer pins.

On 1 January 2027 the independent qualification lifecycle gate passed on a
real, isolated Fabric Local Network. It checked committed transaction
references and authoritative readback for creation, confirmation and
withdrawal on `qualification-education-na`, and identity evidence on
`identity-global`. The browser fixture and the ledger test exercised
separate boundaries. The ledger test did not provision hosted identities
or establish Test Network acceptance.

The 23:13 UTC recheck used Gateway `d7e367c7`, Antifraud Fabric
`1f43883b`, and the isolated network launcher from `fae14eb7`. The
Gateway used the synthetic `Host1MSP` enrollment, waited for valid commit
status and read each record back from the peer before retaining these IDs.

| Local channel | Operation | Committed transaction ID |
| --- | --- | --- |
| `qualification-education-na` | Employer evidence | `9f9a0ebaeb0698e80046fc84cc84c600da41495b1c39d085b422272b56d780bf` |
| `qualification-education-na` | Issuer confirmation | `1e3bb2cbd6f9c09d6540dfadb707409514d44cbae733d7f5f59d4a790f6f1be2` |
| `qualification-education-na` | Revocation | `31f16eb1da70ea5f3572a0a7573e711510b0d98f72ccf072f3df4acdaaf6710d` |
| `identity-global` | Identity evidence | `6b6a5519b1dd95cf92d07fafe1ec06eb953f2bad1c7ad4fed63b1f5fb0eb0073` |

[Local Gateway journey](../test/qualification-fabric.local-network.mjs)

### Education booklet in Personal and Professional

Both portals use the same collection and selection screen under
Documents. The holder opens the available list, selects exact credential
versions and explicitly requests the download. The portal session
determines the holder, forwards only the selected version identifiers
and returns the Gateway attachment with no-store caching policy. A
previous list result does not confer export access. The Gateway checks
current authorization before returning originals. Downloaded packages
carry the selected confidential originals and their existing issuer
proofs.

The browser acceptance journey used separate Personal and Professional
sessions for a synthetic holder. Each portal selected a different record
from the same governed collection. Each download read only the selected
PDF and JSON originals. A subsequent withdrawal prevented another
download. A network-denied verifier opened both actual portal attachments
with independently pinned issuer trust and confirmed the selected
originals.

A trusted source can provision discovery metadata with
`createFirestoreEducationBookletIndex` and supply its paginated `list` as
the document runtime's collection reader. The repository uses the existing
encrypted document index and scopes lookup to the verified tenant,
organization and holder subject. A retry can repeat an exact listing, and
a conflicting entry cannot replace it. The source still checks disclosure
and issuer trust for every selected version. The repository stores only
the version, qualification reference, type and optional label.

When a source files the qualification in governed document sections, use
`createFirestoreIndexedEducationBookletSource` with the shared
`decodeEducationCredentialManifest` decoder. Trusted intake records the
exact canonical issuer manifest and the section entry for each signed
representation. The entry must belong to the holder’s tenant and
organization and match the qualification reference, content ID and
media type. Before writing discovery metadata, the source checks live
holder and issuer authorization, resolves the detached issuer proof and
signed status, and verifies the exact one-credential selection with
the same verifier used by the booklet export. The source rechecks the
section originals and live authorization after verification. A missing
or invalid proof, changed original or withdrawn authorization leaves
the filing unpublished in the collection. Historical entries without
verified admission remain protected and can be made visible by replaying
the exact filing through the same verifier. Bindings are immutable and
encrypted. A linked original stays with its provider.

Browser run `261228-utc-060606` used a signed training record and a
signed qualification with independent laboratory issuer trust. Intake
denied missing proof, altered signed status evidence and another
holder. It kept a historical row hidden until the exact filing
verified again. After restarting the Gateway and its Firestore client,
both local portals exported one selected credential, read its exact
uploaded PDF and linked JSON, and denied the withdrawn selection. A
network-denied verifier read both QR codes from each 300 DPI raster
and verified the corresponding originals. The run used synthetic
issuers and enrolled holder fixtures with Firestore emulation.

Supply `educationBooklets` as a function of the configured section
manager. The resulting export reads through the same section policy,
provider admission and configured scanning as other section downloads.
The deployment still resolves current holder disclosure, issuer QR proof
and issuer status independently. Recording a filing does not supply
those proofs or make the issuer trusted.

Both local portals recovered the collection after the configured Gateway
and its Firestore client restarted. Removing access to one credential
blocked its download while the other remained visible. The lab rendered
one PDF annex from each portal's authorized download, decoded each pair
from a 300 DPI raster and verified that credential's PDF and structured
original with networking denied. The annexes were generated in the lab.
The indexed-source run repeated that journey using a confidential section
upload for each PDF and an admitted, provider-hosted link for each JSON
original. A provider returning replacement bytes caused the selected
export to fail. The test used synthetic enrollment and issuer proofs.
Production issuer provisioning and physical camera scans remain open.

### Signed agreements without connectivity

The local agreement verifier checks the digital original against the exact
manifest version saved by the approving workflow. It requires the saved
signer policy and an authority-signed status snapshot for each signer. Both
independent signatures and ordered countersignatures reuse the shared
detached proof chain. The verifier checks the order of signing when
required. It accepts QR pairs presented in either order.

A desktop lab rasterized both printable annexes at 200 DPI, recovered two
QR codes per signer and verified both policies in a process with network
access denied. The test used synthetic parties and a synthetic authority.
It rejected a changed file, missing proof, stale status and proof from the
other signing policy. The production workflow still requires proof of
signer enrollment, approval and original version management through the
portal and Gateway, plus installed mobile and paper camera testing.

### Gateway approval of a signed agreement

The configured document runtime accepts an agreement version from its
trusted approval source. This source owns the immutable canonical
manifest, the protected original locator and the exact participant
bindings. Each binding identifies the organization, employee and
assignment entitled to sign for that party. The authenticated source
token and live assignment both need `agreement:sign`.

Trusted intake can use `createFirestoreIndexedAgreementSource` to bind
the signing version to an approved section entry. It accepts the
canonical manifest, the reviewed signer roster and a private filing
locator. Before recording approval it checks the reference and original
content identifier against that entry. The encrypted record is immutable.
A repeated identical approval is accepted and a different roster cannot
overwrite it. The trusted deployment supplies the current filing actor
authorized to read the owner's section. A withdrawn filing assignment
or unavailable provider original prevents review and export.

The agreement manager asks for the original using both the document content
identifier and the signing manifest version. This selects the actual
approved filing even if the same bytes were filed under another reference.
The participant-facing API still opens the agreement through its addressed
invitation. The original remains in confidential storage or the enrolled
provider's system, according to how the owner filed it. The local browser
run used an uploaded original for ordered signing and a linked original
for independent signing. Each survived a Gateway restart between
approvals. Both editions downloaded the completed packages. The desktop
verifier recovered all four QR codes from each Professional annex
rasterized at 300 DPI and verified them with networking denied. It rejected
changed originals and the other agreement's proofs.


`GET /v1/document-index/agreements/{version}/signing-request` returns
the exact original and the payload to approve, encoded as standard Base64.
It includes the expected key identifier, the manifest version, the
document content identifier and the signing policy. It checks the
requester's enrollment before reading the original, recomputes the
original identifier and rechecks the signer binding and requester's
session before returning the bytes. In an ordered agreement the next signer can obtain a signing
payload after the preceding proof is committed.

`POST /v1/document-index/agreements/{version}/proofs` accepts only the
detached proof. Signer keys are resolved from the source's trusted
enrollment. The Gateway verifies the signature and checks exact
version, actor and key continuity before storing the proof. Private
signing keys remain with the signing wallet. The response gives the
version and aggregate progress. The repository encrypts the proof and
actor with the version as context, uses a protected lookup and appends
at the expected position inside a transaction. Retrying the same proof
returns progress without appending another signature, provided the
signing assignment still allows access. A withdrawal during the final
source check blocks a new approval before it is appended. The response
also checks the session after reading back the persisted proof. Stored
proof records remain available to the trusted source for verification.

The loopback configured Gateway used separate synthetic OAuth tokens for
two participating organizations, wallet-protected original storage and
Firestore persistence. It completed independent and ordered workflows
after reopening the Gateway and its Firestore client between signatures.
A different organization, insufficient permission, suspended assignment and changed original were denied. The shared offline verifier
accepted the saved proof sets under the corresponding policy.

Personal and Professional present the same agreement approval screen.
An authorized participant opens the version, can download the exact
original and explicitly confirms the review. The portal compares the
current Gateway signing request with the version, original identifier,
key and payload originally displayed. A changed signing request
requires a fresh review. A trusted document session can supply an
enrolled wallet approval callback. The callback receives the reviewed
intent through the backend and must apply the wallet's approval and
custody policy. The wallet returns the detached proof to the backend,
which sends it to the Gateway and shows the resulting progress.

The trusted approval workflow publishes invitations only after
validating the original, required participant bindings and signer keys.
It writes an encrypted index row per participant, with a protected lookup
bound to tenant, organization, employee and assignment. Repeating
publication is idempotent.

For a source with an invitation publication authority, an authorized
filing owner can send invitations for a version already recorded in the
trusted approval source. The token and current assignment both need
`agreement:invite`. The source checks the owner's exact authorization
before reading the original and again before addressing the participants.
`POST /v1/document-index/agreements/invitations` accepts only
`manifestVersion`. It returns the published version without recipient
details. The portal accepts the same version through its authenticated
agreement route. The server chooses the approved document, roster and
signing policy. A caller cannot change them through this action.

A trusted enrollment service can write and withdraw version-specific
publisher approvals using `createFirestoreAgreementPublicationAuthorizations`.
The Gateway uses the read-only authorization method. The protected
Firestore row binds the exact filing owner, employee, workforce assignment
and agreement version. Approval requires a trusted controller decision
and a current source check. Withdrawal persists a new revision so retries
of a superseded decision cannot restore permission. On every publication
check, the Gateway validates the current approval and confirms that its
revision still matches after the authority lookup. See the
[Firestore authorization test](../test/firestore-agreement-publication-authorizations.emulator.mjs).

For the Firestore deployment, use `invitations`,
`authorizeInvitationPublication` and `commitInvitationPublication` from
the same adapter in the agreement source. The Gateway checks the live
publisher assignment again after the authority lookup. Firestore then
compares the exact approval revision and writes the entire approved
roster in one transaction. A withdrawal committed first leaves every
recipient inbox empty for that publication. Repeating a successful
publication keeps the same invitation addresses.

Browser run `261228-utc-015820` exercised the transaction in Personal
and Professional against the Firestore emulator. The late withdrawal and
a separate publisher assignment suspension before the write both returned
an unavailable response and left the recipient inbox empty. A fresh
approval enabled publication and both parties completed the signatures.
The controller authority and signer keys were synthetic.

A deployment module can supply `agreementProofs(sections)` to compose
these adapters with the Gateway's configured section index. Pass that
index to `createFirestoreIndexedAgreementSource` so approval and signing
read the same governed originals as section intake, including current
section permissions, linked provider resolution and configured scanning.
The Gateway refuses to start this factory without document sections and
closes the source on failure. The deployment module still supplies the
controller decision authority and the enrolled signer keys.

Browser run `261228-utc-015405` exercised this configured index in both
portals. Withdrawing section read access blocked preparation before a
proof was stored. Restoring access allowed both signers to finish and
download the offline package and printable annex. The uploaded and
provider-linked originals were synthetic, as were the controller
approval and enrolled signer keys.

Browser run `261228-utc-015119` exercised a stored withdrawal during the
original read in both portals. After a Gateway restart, the same request
was denied and the recipient's inbox had no invitation for that version.
A new approval for the exact publisher and version enabled an idempotent
publication and both parties completed the signatures. The run used
the Firestore emulator and a synthetic controller authority.

The browser evidence `261228-utc-014235` covers publication in both real
local portals. Personal published the ordered agreement filed by upload.
Professional published the independent agreement filed by a governed
link. The other organization could not publish the version. Withdrawing
the owner's publication permission during the original read prevented any
invitation from becoming visible. Restoring the permission enabled
publication and an identical retry. Both parties then completed the
signatures through their addressed inboxes. The test used synthetic
approval decisions written to the protected source. Production still
needs an enrolled approval authority for that preparation step.

`GET /v1/document-index/agreements/invitations` checks the current signing
assignment, then revalidates each invitation against the approved roster
and current signer keys. It returns the agreement reference, immutable
version and current signature progress in bounded pages. The inbox
performs no original file read. A signer opens the exact original only
when beginning review. Revoked assignments cannot use the inbox, and an
invitation never grants another actor authority.

#### Download a completed agreement

When the document runtime supplies an offline agreement builder,
`GET /v1/document-index/agreements/{version}/offline-package` serves a
private attachment with `Cache-Control: no-store`. The addressed worker
needs both `agreement:sign` and `agreement:export-offline` in the source
token and active assignment. An incomplete agreement returns a conflict.
The Gateway reads the exact original and persisted signature pairs. The
trusted builder loads current signer status and validates the evidence
against the expected policy before encoding it. Before serving the bytes,
the Gateway reads the original again and checks the latest signing
binding and export permission. If the provider changes the file or the
assignment loses access during preparation, the request is refused.
A local run suspended the signing assignment during the final original
read for each signing policy and confirmed that no proof was saved. It
also withdrew export permission during the final original read and
confirmed that the same browser received no offline package. Both
agreements completed after restoring access, and their PDF annexes
verified again in the network-denied desktop lab.


The package carries the original, manifest, signed status snapshots and
two QR code values per proof. The verifier must know the expected agreement
and signer status authorities through its trusted workflow. Opening a file
cannot establish that authority. The package should be stored with the
same care as the original.

On the same authenticated agreement download, `?format=proof-annex`
returns a private PDF with two printed codes per signature. The server
renders the saved detached proofs and checks the original, signer roster
and export permission again before releasing the PDF. The package remains
the source of the exact original and signed trust snapshots for the
offline verifier.


The browser evidence `261228-utc-012840` covers requests for this format through the
actual same-origin portal route for both editions and both signing
policies. A withdrawal during preparation withheld the PDF, and a
withdrawn session could not reuse the download URL. The Professional
PDFs each produced four readable QR codes at 300 DPI in the offline
desktop test `261228-utc-012852`. That test checked the exact original,
rejected proofs from the other policy's agreement, and ran with network
access denied. The download format is available through the portal route.
The inbox shows the printable PDF next to the original verification
package when the completed entry includes both export flags. A Gateway
that advertises package export alone still shows the original link.
The browser run `261228-utc-013403` clicked the PDF link in Personal
and Professional for independent and ordered agreements. Revoking
permission removed both links and blocked the saved PDF URL. The
offline test `261228-utc-013423` recovered four QR codes from each of
the four downloaded PDFs at 300 DPI and verified the signatures without
network access. It also rejected a changed original or the other
agreement's proof set. Physical paper and camera validation remain
separate checks.

The local configured Gateway held proofs in the Firestore emulator and
reopened its client between signatures. The SDK backend handler downloaded
both completed agreements over HTTP from that Gateway. The scoped route
refused a signing-only token, another party, a changed original and revoked
signer status. For each downloaded package, a PDF annex printed four codes
across two pages. The verifier recovered all four codes from a 200 DPI
raster while denied network access and checked the exact downloaded
original using the independently pinned synthetic authority. It rejected an
altered original and the QR pairs from the other agreement.

The published Antifraud Node SDK 0.14.0 also completed both signing policies
against the configured local Gateway using the same SOS Vault contract with
PostgreSQL and with a named Firestore emulator database. The SDK recovered the
exact original. The ordered second signer had to wait for the first proof,
and the independent signers could submit in reverse order. The restarted
Gateway runtime recovered the predecessor payload. The host retained both
exact proofs and rejected a replay under a withdrawn assignment or a token
bound to the other profile. The direct Firestore proof collection stayed empty.
The configured PostgreSQL run also verified registered review, original read
and ordered proof submission over encrypted Communication. It denied the
direct signing endpoints while the registered profile was active and denied
the registered job from another profile or after assignment withdrawal.
The registered profile also lists addressed invitations and lets the
authorized filing owner publish them through the same encrypted transport.
Result lookup verifies that every addressed invitation was committed and
that the publication approval is current. It withholds the receipt after
withdrawal or a missing invitation. The registered export profile also
serves the verified agreement package and printable signature annex through
encrypted Communications. Exact bounded chunks come from one scoped Vault
publication. Their release requires a current assignment and the same signer
status. The SDK verifies the assembled digest before delivering the file.
[Configured agreement acceptance](../test/firestore-invoice-index.emulator.mjs)

Personal and Professional both use the shared agreement panel. The inbox
shows the offline download only when the agreement is complete and the
current assignment has the export permission. The browser uses the existing
same-origin agreement route and its Node SDK attachment reader. Local browser
acceptance opened and signed both policies, reloaded the persisted
invitations and downloaded the exact original and signatures in each portal.
A live withdrawal in Professional blocked the same session's copied
download URL and removed the link on refresh. The desktop verifier also
checked the Professional browser downloads with network access denied,
using all four codes from each PDF annex at 300 DPI. One code in this run
was unreadable at 200 DPI with the lab reader.

On 2 January 2027 UTC a separate browser run used the exact packed
SDK candidate with the registered HTTPS Gateway transport. Personal
completed the independent agreement and Professional completed the ordered
agreement. Each journey had a distinct publisher and two signer sessions
enrolled on the same local document Gateway. The ordered countersigner
was refused before the first approval. After the second approval, the
holder refreshed the inbox, obtained the exact offline package and A4 and
US Letter PDFs, and lost download access when the offline capability was
withdrawn. The offline verifier checked the exact original and two QR
values for each signer. An independent PostgreSQL Vault client recovered
both proofs after the Gateway restarted.
[Registered agreement browser test](../test/helpers/agreement-portal-browser.mjs)

Both Expo Web variants opened these portal downloads with browser
networking disabled. The screen required an independently provisioned
agreement version and signer policy. It verified both policies using
the saved signatures and, separately, using the four code values
recovered from each 300 DPI PDF raster. The UI rejected an unexpected
agreement version, a changed original, the other agreement's codes and
stale signer status. The invoice acceptance flow passed after the same
camera and file controls were reused. Metro exported native bundles for
both variants on Android and iOS.

The locally installed Professional Android candidate also cold-started
with airplane mode enabled and no development server. It opened the
exact portal downloads in Android's file picker and verified the two
required signatures in each signing policy using the saved proofs.
Expo Crypto initialized the native random-values interface before JOSE
loaded in Hermes. This run used an x86_64 emulator and synthetic approved
trust. Native physical camera scanning, installed iOS acceptance and
governed production trust provisioning remain open.

Production enrollment, legal signing policy and network acceptance
remain separate release gates.

## Scoped original disclosure

The HTTP adapter is opt-in. The artifact manager checks an already uploaded original by content ID and binds its disclosure to a current recipient tenant, verified organization, employee, assignment, role and installation. Authentication of the source and recipient uses separate trusted adapters. The installation obtains only the explicitly disclosed reference and bytes. Source authority comes from the authenticated organization and the explicit management capability. The grant expires or is revoked, and a new request from the same connection is checked against current authority. A pending download checks again after reading the bytes.

Before a new share is recorded, the service verifies the exact original
and checks again that the requesting employee has the same active
assignment and authority to share. It also resolves the selected
accounting connection again. A withdrawn assignment or a changed
recipient binding prevents the share from being recorded. Standing rules
also recheck the required source scopes and current recipient binding
after checking the reference invoice.
In both local browser portals, the test paused a direct share during
the ERPNext PDF read. It separately suspended the source assignment and
recipient connection. The browser reported each refusal, the active
grant list was unchanged after restoring enrollment, and Firestore had
no new grant for the rejected share.


| Request | Authenticated caller | Data or result |
| --- | --- | --- |
| `POST /v1/document-disclosures` | Source with the document disclosure management capability | Exact artifact ID, registered recipient connection reference and expiration in Unix milliseconds. The service returns the disclosure ID and source organization reference. |
| `GET /v1/document-disclosures` | Bound accounting connection | Entries for its current assignment and installation. |
| `GET /v1/document-disclosures/{id}/file` | Same bound accounting connection | Exact original attachment, with private cache behavior. |
| `DELETE /v1/document-disclosures/{id}` | Authorized source organization | Idempotent withdrawal. The connection loses future reads. Copies already retrieved remain subject to the recipient's handling obligations. |

The ERPNext lab uses in-memory grants and synthetic identity resolution. A separate adapter test uses Firestore with encrypted grant claims, a protected installation index and atomic withdrawal. The hosted composition still requires deployment key custody, an authoritative source organization and workforce resolver, verified recipient and client enrollment, and attributable decision auditing. The private invoice index supports both uploaded originals and governed provider links. Separate metadata and file permissions remain open.

[Firestore transactions](https://firebase.google.com/docs/firestore/manage-data/transactions)

### Authorize future invoices from a verified supplier

A source organization can authorize one accounting installation to retrieve
new invoices from the issuer of a verified invoice already in its index.
Creation requires an active workforce assignment, read and disclosure
management permissions, and the separate `document:disclose-future` scope.
The portal BFF uses its enrolled SDK custody to submit and retrieve the
job at `POST /v1/didcomm/communications` and
`POST /v1/didcomm/communications/_result`. The browser receives the issuer,
expiration and approved accounting connection for the selected invoice.

The encrypted Communication carries one `InvoiceIndex` operation with the
seed invoice's exact artifact ID. Use `create-standing-invoice-grant` with
the approved recipient reference and expiry in Unix milliseconds,
`list-standing-invoice-grants` to recover current rules for the seed, and
`revoke-standing-invoice-grant` with the specific rule ID to withdraw it.
The Gateway derives the issuer from the verified seed and caps the rule
at 30 days. An exact signed job replay recovers the same rule after
checking the original authorization and current recipient. A historical
protected issuer binding supports listing and withdrawal even when the
seed proof can no longer be verified. The previous direct HTTP endpoints
for these rules are retired.

After authorized supplier issuance, the Gateway binds the signed PDF and
XML together if both versions joined the recipient's invoice index after
authorization. Accounting discovery presents the pair after verifying both
originals and required recipient acceptance. Existing invoices and other
suppliers require separate authorization. Withdrawing the rule closes
future reads on both originals for the previously authorized connection.

At the end of accounting discovery, the Gateway reads the eligible grants
and their standing rules together from protected storage. A withdrawn
grant or rule is omitted even when its signature and acceptance were
already verified during that request. The owner can still manage the
historical invoice entry. Verification and download recheck the
installation session after the final proof lookup and check persisted
withdrawal before returning the result. Both browser portals withdrew
the standing rule while the same ERP installation's discovery waited
for its final Firestore read. The request returned neither representation.

The registered management run used the Personal and Professional browsers
with the packed Node SDK candidate and an isolated Firestore-backed SOS
Vault. Both browsers authorized and withdrew a rule against the signed
seed invoice. A separate Vault client read back each decision. The Gateway
also refused the former direct routes and a direct general disclosure
withdrawal of a standing rule. Exact replay returned the same rule, and a
restarted Gateway reopened it from the Vault. Another profile could neither discover nor revoke it.
Retiring the seed issuer trust left the authorized historical withdrawal
available through the encrypted request. The suite passed seven tests
without skips.

Repeat with `ANTIFRAUD_TEST_STANDING_PERSONAL_ROOT` and
`ANTIFRAUD_TEST_STANDING_PROFESSIONAL_ROOT` pointing to isolated portal
checkouts containing the same packed SDK candidate. Use the shared
Vault fixture and provide `ANTIFRAUD_TEST_PLAYWRIGHT_MODULE`.

## Private invoice index

The invoice pilot uses the canonical [Schema.org Invoice](https://schema.org/Invoice)
type as the governed classification for a private collection of invoice
originals. The file remains a DigitalDocument and MediaObject. The
classification does not validate the accounting data or establish that the
issuer signed it.

When the document service source provides an invoice index repository,
uploading that classified document records its exact version for the
authenticated tenant and organization. An exact upload may be retried
without a duplicate reference. For a provider-hosted original an authorized
owner can index an already-governed original or capture its exact version
through an approved provider connection and opaque reference.
The source is fixed at registration. Lookup and download require current
owner read authority and match the complete scope and content identifier.

When the invoice index is enabled, the Gateway checks filenames and bytes
before admitting a new invoice. PDFs require the `.pdf` extension and PDF
header. XML requires `.xml` and well-formed UTF-8 XML 1.0 without a
document type declaration, limited to 48 nesting levels.
`application/xml` and `text/xml` are supported. Direct PDFs filed through
the invoice index have a two-mebibyte original limit and a separate bounded
JSON envelope. Other direct confidential uploads retain the one-mebibyte
JSON body limit, including encoding overhead. Governed links retain the
maximum of eight mebibytes of original content. The link adapter
checks the new invoice before writing its binding. File-type admission
provides evidence for part of OWASP ASVS 5.0.0 V5.2.2. Full PDF validation,
malware policy and business XML profile validation remain separate.
The local Personal and Professional browser runs rejected a malformed
provider XML before it appeared in the index, then completed the signed
invoice and accepted fulfillment journey with the corrected provider
original. ERPNext read back one private PDF and one draft after parallel
destination requests.

| Route | Purpose |
| --- | --- |
| `GET /v1/document-index/invoices` | List the current tenant and organization's indexed invoices in bounded pages. Recheck source access after reading the page. |
| `POST /v1/document-index/invoices` | Index a governed linked original by exact artifact ID, or register and index the exact version returned for an approved provider and opaque document reference. |
| `GET /v1/document-index/invoices/{artifactId}/file` | Return the exact stored or linked original after rechecking source access. |

The Firestore adapter encrypts metadata, indexes only a protected scope
identifier and returns an opaque pagination cursor. The emulator exercised
concurrent writes, storage readback with a new database client, pagination
and cross-tenant denial. Both local portals exercised a source assignment
withdrawn during the Firestore page read and during linked original retrieval.
The in-flight requests disclosed neither invoice metadata nor provider bytes.
A subsequent request using the withdrawn assignment was also denied. The pilot uses the invoice class while the
approved investor and other sector taxonomies are resolved separately.

For interactive invoice intake, the Gateway rechecks the same assignment
and the required write capability after upload admission or provider
retrieval. A withdrawal detected at those checkpoints stops the
original write or link binding. It checks authority again before adding
either representation to the index and before returning the receipt.
When a protected write was already completing, the persisted record
may remain available for an authorized exact retry. The withdrawn
request receives no invoice receipt.

In browser run `261228-utc-030651` both portals withdrew a buyer assignment
after reservation of upload capacity and during provider retrieval.
The Gateway denied both writes and disclosed no receipt. The upload
view reported its generic unconfirmed result, and the link view
reported that it could not save the invoice. The protected store
contained neither denied original nor binding. Restoring authority
allowed exact retries and the normal unpaid ERPNext draft journey.

#### QuickBooks Online invoice PDF source

The trusted linked-provider module can supply
`createQuickBooksInvoicePdfProvider` for an admitted invoice. Resolve
the company ID and OAuth access token from the approved connection on the
server. Use the invoice ID as the exact provider document reference.
The adapter calls the configured sandbox or production QuickBooks API
and accepts a bounded PDF response. The linked index records the digest of
the bytes it receives. If QuickBooks changes the invoice or its form
style and renders different bytes, a saved exact-version link refuses
that result. Removing the admission prevents another provider request.

This adapter covers PDF intake. QuickBooks returns a PDF rendered with
the company's form settings. Signing, structured invoice data and
accounting imports have their own proof and integration contracts.
[Intuit invoice API](https://developer.intuit.com/docs/api/accounting/invoice)
and [Intuit OAuth 2.0](https://static.developer.intuit.com/output_html/qbo/docs/develop/authentication-and-authorization/oauth-2.0.html).

Browser run `261228-utc-022215` used a local QuickBooks API fixture
and separate test companies. Personal and Professional filed a linked
invoice, retrieved its exact PDF, rejected changed bytes and stopped
fetching after the admission was withdrawn. The test also denied access
from the other tenant.

On December 30 UTC, the actual authorized QuickBooks Sandbox returned
different PDF bytes on consecutive reads of the same invoice. The encrypted
link kept its original content identifier and refused the replacement. An
explicitly filed copy in the private invoice index preserved the first
download byte for byte across separate Firestore emulator clients. A foreign
tenant got neither the link nor that copy. Withdrawing provider admission
stopped further QuickBooks requests. The copy remained available under its
own invoice permissions. Use an authorized upload when the business needs
to preserve the precise PDF received from a renderer. The linked-document
manager never takes that copy on its own.

The [live Sandbox test](../test/quickbooks-linked-invoice.live.mjs) accepts
an already authorized Sandbox access token, company ID and existing invoice
ID in `ANTIFRAUD_TEST_QBO_ACCESS_TOKEN`, `ANTIFRAUD_TEST_QBO_REALM_ID` and
`ANTIFRAUD_TEST_QBO_INVOICE_ID`, respectively. Run it against a loopback
Firestore emulator after building the Gateway. This exercises the provider,
invoice index and encrypted store in the local lab. It does not submit a
bill to QuickBooks or exercise its live source from a deployed portal.

## Private document sections

A deployment can enable private sections in the document runtime through
`sectionDocuments`. The source module supplies current section policy and
encrypted metadata storage. The built-in confidential artifact store uses
a separate tenant-scoped namespace for section originals by default. A
deployment with an existing independent store may supply
`sectionDocuments.artifactsForTenant` explicitly. That adapter must keep
section originals outside the general artifact and invoice namespace.
Existing independent stores retain their current object identities through
that explicit configuration.
The Gateway scopes provider bindings to the exact section and supplies that
section to the trusted provider resolver. The initial fixture
contains an agreements section using Schema.org `DigitalDocument` PDFs.
Production section identifiers, classification links, permitted media and
read or write rights come from the deployment's approved policy for the
current actor and organization. Invoice intake retains its dedicated workflow.

A trusted source can install an organization catalog with
`createFirestoreDocumentSectionCatalog`. Each immutable revision preserves
its source reference, section identifiers and labels, classification
identifiers and labels, allowed media types and the groups assigned each
operation. The catalog has an encrypted 64 KiB input bound. Exact replays
return the same revision. A conflicting revision cannot replace it, and
ambiguous section or classification IDs and the reserved Invoice
classification are rejected.

The deployment supplies the currently approved revision for each exact
tenant and organization. `createDocumentSectionPolicyResolver` reads that
revision on each request and rechecks the approved reference before
projecting actions for the groups on the authenticated assignment. The
existing section manager also checks the actor's token capability. A
missing or changed approval returns no sections. A stored new revision
takes effect when the deployment selects it.
The current portal contract exposes section and classification IDs, media
types, approved display labels and effective read or write rights. The
protected catalog retains the source reference for review.

A deployment can back the approved-revision lookup with
`createFirestoreDocumentSectionCatalogApprovals`. Its trusted enrollment
service records a controller decision for a catalog that exists in the
same tenant and organization. The selection is an encrypted row with its
own revision. A withdrawal remains effective after restart and a retry
against an older selection revision cannot restore access. The resolver
checks that the selected approval is current and that the stored selection
still matches after the authority lookup. Previously filed originals retain
their exact bytes and become readable again if a new approval grants access.

Browser run `261228-utc-021618` used this selection in Personal and
Professional. A controller withdrawal during a section list prevented
the response from revealing either document reference. A fresh Firestore
client still refused original downloads. A new approval restored access.
The catalog and controller authority were synthetic.

The synthetic agreements catalog tests this mechanism. Both real portals
loaded catalog revisions from Firestore through a fresh reader. Each
opened its existing private originals after activating the review
revision, and a filing request from a previously open form was denied.
The original investor classification remains pending as a source for a
reviewed revision.

Use `catalog.recordAdditions(owner, baseRevision, additions)` when importing
an approved taxonomy that supplements an existing catalog. Select the base
from the current approved catalog for that tenant and organization. Supply a
new revision and a `sourceReference` pointing to the reviewed reconciliation
with the original taxonomy. The addendum can propose new sections and
classifications. A reused section must keep its label and groups. A reused
classification must keep its label and media types. The protected revision
records its base revision and retains all prior sections and classifications.
Existing index entry identifiers and document bytes are unaffected.

Recording the candidate does not activate it. The controller must explicitly
approve the new revision. Approval rejects an addendum prepared from a
superseded base even if its request names the current selection revision.
Reconcile it against the current catalog before submitting a new approval.
Synthetic fixtures exercise this process while the original investor taxonomy
remains unavailable.

The compatibility section HTTP contract is under
`/v1/document-index/sections`. The configured source can enable
`invoiceCommunications.sectionReads` to route catalog and page reads only
through the registered encrypted Communication submit and result POSTs.
Enroll the reader with `document-section:read` and a current assignment
and group. A logical `GET` operation in the operation document uses type
`DocumentSection`. Use `read-document-section-catalog` with ID `catalog`,
or `list-document-section` with the section ID and optional
`meta.cursor`. The reply keeps request order and each Communication ID.
The Gateway checks current section policy again before returning the saved
reply. It refuses the reply if its authorized result has changed.

For an exact original, use `read-document-section-original` with the section
ID, `meta.entryId`, `meta.artifactId` and a 32 KiB-aligned `meta.offset`.
Each Communication requests one fragment. The correlated reply identifies
the version and references one top-level DIDComm binary attachment. The
Gateway revalidates current section access and the indexed original on both
submission and result retrieval. The SDK verifies the full content digest
before releasing the assembled file.

To file a governed external link, use the logical GET operation
`preview-document-section-link` with the section ID and the document
reference, classification, provider reference and provider document
reference. The result returns the exact provider version as a content
identifier. File that version with the logical POST operation
`register-document-section-link` and its `meta.artifactId`. Each
operation uses one Communication and a separate encrypted POST for its
result. Filing checks the exact bytes before recording the binding.
Receipt retrieval reads the existing entry, verifies the binding against
the current provider and rechecks filing authority. Both operations
require section write and governed link registration scopes.
The local shared BFF and SDK composition registered and downloaded an
exact provider link for separate synthetic Personal and Professional
accounts. It denied downloads after withdrawal and retained 16 encrypted
jobs in the Firestore emulator across the two accounts and all reads.

The registered section profile disables all direct section routes when
enabled. A deployment can opt into registered section uploads with
`invoiceCommunications.sectionUploads` alongside `sectionReads`.
The caller must have an active enrolled assignment with section write
permission. Submit one Communication with the logical POST operation
`upload-document-section`, the section ID and `meta.document` and
`meta.fileName`. The Communication references exactly one inline binary
attachment in DIDComm `attachments[]`. The Schema.org descriptor must
identify that attachment, media type, byte count and exact SHA3-384
content identifier. The file is limited to 700 KiB. Filing uses the same
section policy, upload admission and storage as direct section intake.
The separate encrypted result POST revalidates the policy and recovers
the already filed version and original without repeating upload admission
or the write.

Only an enrolled section writer can submit an envelope above 128 KiB,
and a larger envelope must carry a single registered section upload. The
enrollment custody must honor the Gateway-supplied envelope limit.
Firestore supports a 2 MiB encrypted upload envelope in bounded rows
with the same expiry. A worker verifies the reconstructed ciphertext
before claiming it, and completing the reply removes the fragments
atomically. Ordinary request and reply limits stay at 128 KiB. The
emulator test covers cross-scope denial, duplicate submission, fragment
tampering and recovery by another worker. Compatibility routes remain
available on deployments without the registered section profile.
The local shared BFF composition used the packed SDK candidate, signed
encrypted requests, the live Gateway handler and Firestore emulation.
Synthetic Personal and Professional assignments filed and recovered
700 KiB and 40 KiB originals respectively, with exact byte comparison.
Both were denied the other assignment's version, and the Professional
assignment lost access after withdrawal. Firestore retained 26 completed
encrypted replies and no upload fragments.

The 2026-12-29 browser run used the real Personal and Professional Next.js
screens from commits `1976307` and `d5d0fd6`. Both temporary checkouts
used the immutable Node SDK candidate from `cb6b945` and resolved its exact
`antifraud-data-utils-ts@0.9.0` dependency. In Chrome, a synthetic user
selected Agreements, uploaded an original PDF, reloaded the page, reopened
the section and downloaded the exact bytes. Personal used 700 KiB and
Professional used 42 KiB. Professional was denied the exact Personal
download URL, and both existing URLs were denied after withdrawal of the
respective assignments. The loopback Gateway received only the registered
encrypted POSTs over HTTPS. The Firestore emulator returned 34 completed
encrypted replies and no upload fragments. This run used synthetic
enrollment and proved the real browser through the shared BFF. Registry
pins and the deployed provider's authentication, custody and persistence
remain separate acceptance gates.

The [local HTTP contract test](../test/registered-document-sections.test.mjs)
sends a signed and encrypted batch, checks ordered catalog and page readback
and exercises direct GET denial and scope withdrawal.
The local shared BFF composition with the Node SDK candidate exercised one
Personal and one Professional synthetic session with separate custody and
tenant scope. It returned each catalog and page through encrypted POST,
denied withdrawal and direct routes, and persisted four encrypted jobs in
the Firestore emulator.
The original-download follow-up used two fragments for each of the two
sessions. Both reconstructed exact bytes, rejected withdrawn access and
retained eight encrypted jobs across catalog, page and original reads.
Submission currently executes an admitted job before acknowledging it.
Result retrieval is a separate correlated POST. A separately running job
worker and its recovery behavior require their own acceptance.

| Method and relative path | Operation |
| --- | --- |
| `GET /` | Discover sections, currently permitted classifications and access. Use the base path without a trailing slash. Recheck the assignment, groups and capabilities after reading the approved catalog. |
| `GET /{section}` | List the caller's indexed versions with an optional opaque `cursor`. The Gateway rechecks the assignment and classification policy after reading the page. Continue until the response omits `nextCursor`, including when a page contains only entries filtered by current classification policy. |
| `POST /{section}/uploads` | File one Schema.org document graph, inline DIDComm attachment and safe file name. The document node's identifier is the logical reference. |
| `POST /{section}/links` | File `documentReference` and `classification` using a server-approved `providerReference` and opaque `providerDocumentReference`. |
| `GET /{section}/{entryId}/file` | Download the exact original while the assignment and section policy still permit access. |

An index entry identifies the logical document, classification, immutable
file content identifier, recorded source and indexing time. The service
creates the entry identifier from the logical reference and content
identifier. An exact retry returns the same entry. A replacement file has a
new content identifier and can be filed as a separate version. A provider
link whose bytes change stops serving the previous entry. Filing preserves
provenance and exact bytes. A signature or issuer verification continues
through its separate workflow.

The Gateway rechecks the same assignment and catalog after upload
admission or a provider fetch. A withdrawal detected at those checks
stops the protected file write or provider binding. Before publishing
the entry and after the index write completes, the Gateway confirms that
the current classification still permits the exact media type and the
actor still has filing permission. If authority changes while a protected
write is already completing, the write can remain private. A withdrawn
actor receives no filing receipt. An authorized retry can recover the same
entry and original. Quota reservations and private staged bytes follow
the existing retention and reconciliation rules.

Browser run `261228-utc-030232` withdrew the protected catalog approval during
upload admission and during the provider fetch in both portals. Neither
attempt created an original or link in the selected section. Reapproving
the catalog allowed the same original and link to be filed and reopened
byte for byte. The configured Firestore test separately confirmed that
the general artifact route could not release a section original.

The Gateway derives scope from the current tenant and organization.
Section metadata uses encrypted storage and keyed exact lookup. Uploaded
originals and their file metadata are sealed under the organization wallet
with a tenant-bound envelope and independent object namespace. Generic
artifact and invoice grants use their own storage paths. File responses are
private attachments and the Gateway rechecks the active assignment after
fetching an original.

Run `test/section-document-index.test.mjs` for the manager and HTTP
contracts. `test/firestore-section-document-index.emulator.mjs` exercises
the configured Gateway with signed synthetic Personal and Professional
sessions, protected Firestore persistence and an authenticated loopback
provider. It verifies resuming a new Gateway instance, exact uploaded and
hosted bytes, scope isolation, denial on provider changes and withdrawal
during both page reads and original retrieval. This provides local V5, V8, V9, V10 and V14
evidence within that tested scope.

Both portals exercise the same `DocumentSectionPanel`, browser transport
and `/api/documents/sections` route. The local browser journey starts the
actual Next.js portals with separate signed fixture sessions, selects the
approved agreement section, uploads one PDF and binds one provider original
in each portal, then reloads and downloads all four exact originals. It
verifies a cross-tenant request, provider replacement and assignment
withdrawal are denied. Both portals also deny a page when the assignment
is withdrawn after Firestore returns its entries. The index contains four
encrypted entries. The
browser run uses pinned local TLS, temporary SDK and UI package candidates,
and Firestore emulator persistence. The production catalog including the
original investor taxonomy, deployed authorization and provider acceptance
remain release gates.

The 2 January 2027 UTC repeat mounted the registered custody authority in
both actual Next.js portals. Each browser opened the agreements section,
filed its own PDF and downloaded the exact bytes from the configured
Gateway. In the same sessions both browsers downloaded the booklet
package and A4 and US Letter annexes. A withdrawn section assignment
received no original and a withdrawn booklet holder received no archive.
The trace contained only encrypted Communication POSTs from the portal
servers to the Gateway. This run used synthetic authority, Firestore
persistence and the immutable local Antifraud Node SDK candidate.

## Authenticated document Gateway

The opt-in `documents` runtime accepts OAuth access tokens for separate
document source and accounting audiences. It verifies the signature with
pinned issuer keys, requires the access token type and an approved client,
and enforces a maximum lifetime of 15 minutes. At startup, each configured
audience must have public verification keys with unique identifiers for its
selected signature algorithm. The server accepts RS256 keys of at least
2048 bits and ES256 keys on P-256. Unrelated public keys for other policies
may coexist in the supplied set. An invalid verification set aborts startup
and closes the source. The Gateway grants only the permissions shared by
the token scopes and the current enrollment's capabilities. The registered token binding is looked up before every
operation, using issuer, subject, client and token identifiers. A protected
read checks the recipient credential again after retrieving provider bytes
and before releasing the original. The source
module supplies the individual or employee assignment and the ERP
installation assignment. Browser and token authorization claims do not
establish organization authority.

A deployment can configure `authentication.invoiceSender` with its own
issuer, audience, approved clients, pinned public keys and
`resolveAdmission(binding)` callback. The source uses that callback to
resolve the currently verified supplier service from its exact
`issuer`, `subject`, `clientId` and `tokenId` admission. It returns only
the verified sender reference and current delivery capabilities. Keep the
sender audience distinct from portal, accounting and accounting workload
audiences. Configure `addressableInvoiceIntake.directory.resolveVerifiedRecipient`
to look up the destination independently. The Gateway rejects a managed
sender profile combined with a second sender authenticator.

The Gateway accepts `invoice:deliver-inline` for a file attachment and
`invoice:deliver-link` for an approved provider link, subject to the live
supplier admission and the destination's filing authority. The sending
token has no portal or accounting permissions. The intake path rechecks
the sender's admission and destination authority during delivery. File
receipts and organization signatures remain separate.

Local browser run `261228-utc-042049` used one signed supplier token with
both Personal and Professional recipients. Portal audience tokens,
link-only tokens used for inline delivery and withdrawn supplier
admissions were refused before filing. Both recipients recovered their
exact PDFs with the current admission, and ERPNext imported only while
its separate accounting grant remained valid. The local enrollment and
ICA responses were synthetic. The Firestore test separately withdrew
supplier admission during filing and verified that the original was
unavailable.

For durable delivery-token admission, configure
`createFirestoreDocumentAccessAdmissions` with
`resolveInvoiceSender` and use the registry's `resolveInvoiceSender` as
`authentication.invoiceSender.resolveAdmission`. The live authority
checks the verified organization and the exact enrolled delivery service.
A trusted issuer or enrollment service calls `admitInvoiceSender` with
the token binding, supplier reference, delivery service reference,
permitted operations and expiry. The admission is encrypted. It is
scoped separately from portal and accounting admissions. The stored
operations are a ceiling even if the live service later gains rights.
Call `revoke('invoice-sender', binding)` to withdraw that exact token.
The Gateway checks the withdrawal again after looking up live authority.
A replacement service or supplier needs a new admission. The issuer may
enroll a newly issued token after the applicable approval.

Local browser run `261228-utc-042957` used the protected admission
registry and synthetic ICA responses. It revoked one supplier token
before Gateway restart and revoked another while each recipient's
delivery was being filed. The Gateway denied both revoked tokens and
refused to readmit their bindings. The interrupted attempts left no
original or invoice index entry. A separately enrolled supplier token
then completed the exact deliveries to Personal and Professional.
The recipients downloaded their originals byte for byte. ERPNext
confirmed authorized imports and zero imports after the accounting
grant was withdrawn. Deployed issuance, revocation and service
verification require separate Test Network acceptance.

Use `createFirestoreInvoiceDeliveryServices` as the live service authority
behind the supplier token admission registry. A trusted controller
enrollment handler approves the exact tenant, verified supplier and
installation or workload service, with the allowed file and link
operations. The service authority checks the current organization,
controller approval and service assignment on use. A supplier token
cannot get more delivery operations than those permitted by its token
scope, token admission, service approval and live assignment.

The authorized controller withdraws that exact service. The encrypted
withdrawal remains effective across Gateway instances. A token bound
to the retired service can no longer send a file or link, even when
its signature and expiry are still valid. A new service requires its
own approved service reference and token admission. These decisions
apply to the supplier's sending authority. The recipient filing policy
and the accountant's read grant are checked separately.

Local browser run `261228-utc-044045` used a protected service approval
and a current supplier lookup through the ICA service with synthetic
identity data. For both portal variants, the controller withdrew a
sending service during filing. The same token yielded no receipt, file
or index entry. A replacement Gateway still refused the retired
service. The supplier's separately approved service completed both
exact PDF deliveries. ERPNext confirmed imports under the accounting
grants and found no eligible import after withdrawal. Test Network
still needs enrollment and withdrawal from the actual controllers
and services.

Use `createFirestoreInvoiceDestinations` as the recipient directory behind
`addressableInvoiceIntake.directory.resolveVerifiedRecipient`. A trusted
controller defines which verified organization owns an address, the exact
active filing account and its permissions for attached files or provider
links. The protected record binds the address to its owner. A current
identity lookup must resolve the same organization and tenant. The
Gateway reads the account's current assignment and only projects the
approved filing operations. That account does not obtain read or accounting
access from the destination approval.

The controller changes or withdraws a route using its exact revision.
An exact retry of the same decision returns the stored revision. A stale
controller decision cannot restore a withdrawn route. The controller can
approve the next revision for the same verified recipient without changing
the address. Withdrawals target the recipient route and do not depend on
individual supplier approvals.

Local browser run `261228-utc-044824` withdrew each recipient route
during a 2 MiB supplier delivery. The attempted filing returned no
receipt and left no original or invoice index entry. The other
recipient's route remained active. A replacement Gateway still denied
the withdrawn route. An independently approved next revision let
the same delivery complete to the original recipient. Both recipients
downloaded their exact PDFs and ERPNext enforced the separate accounting
grants. This run used a synthetic controller and local Firestore.

Use `createFirestoreDocumentServiceSource` in the deployment-owned
module exported as `createDocumentServiceSource`. Supply the named
Firestore authority storage and the host's SOS Vault repository with ordered
cursor support. The Vault owns confidential originals, invoice metadata,
issuance approvals, signing requests and proofs. The module also supplies
the protected index keys, tenant wallet, approved link reader, token trust
configurations and current controller, assignment and identity authorities.
The hosted runtime requires the configured scanner and tenant-scoped
original storage.

The returned `enrollment` exposes writers for the supplier service,
recipient destination and exact token bindings. Keep them in trusted
enrollment or controller operations. Provide `resolveProviderLink`
only for an approved provider integration. This callback maps the
protected locator to an enrolled provider and opaque document reference.
The shared profile supplies no identity records, keys or partner approvals
and has no fallback demo mode. Its collections keep distinct protection
domains under the supplied prefix. An existing deployment must use its
existing protected stores or verify migration before replacing the source.

Browser run `261228-utc-045623` started the configured Gateway through
its normal source module with the shared profile. The trusted fixture
enrolled the supplier service, the two buyer routes and the signed
portal, supplier and accounting credentials through the same profile.
Both portals recovered exact attached invoices. The source resolved
the approved ERPNext link. Supplier and destination withdrawals
survived Gateway restarts, and ERPNext used a separate accounting grant.
The test used synthetic identity and controller enrollment.

The source can use `createFirestoreAccountingConnections` as the
protected accounting connection registry. Use its `resolve` for
both `resolveDisclosureRecipient` and the token admission adapter.
A trusted enrollment service approves the opaque connection reference
for an exact employee role and installation, or for a workload with an
explicit invoice source and operation set. The source supplies the
current controller decision, organization verification and assignment.
The Gateway checks the connection again after resolving that authority.
Workload permissions apply only where current assignment and approval
agree.

Withdrawal leaves an encrypted tombstone. A previously issued token for
that connection can no longer authenticate the recipient, even before
the token expires. A new enrollment requires a new connection reference
and separate grants. The registry stores neither the bearer credential
nor accounting records. In the local acceptance, both browser portals
completed the original invoice journey with ERPNext. The test used
synthetic organization verification and controller decisions, and held
valid access tokens across organization verification loss and permanent
connection withdrawal. Both events blocked further listing and downloads.
Test Network still needs the actual identity, controller and ERP
enrollment sources.

#### Portal session continuity

For a holder reading documents from their index, a trusted portal enrollment
service uses `admitPortalSource`. For a professional with an approved role
and installation, it uses `admitPortalRecipient`. Both record an opaque
server-side session reference with the exact issuer, subject, client,
token, assignment and expiry. The professional also needs an active
connection and the disclosure for the original. The browser does not
select any of these bindings.

Configure `authority.tokenAdmissions.resolvePortalSession` to look up
the current session at its trusted authority. It confirms the same
identity, profile and document assignment, together with the approved
connection for professional access. Pass an opaque reference to that
authority and keep the browser cookie and bearer token in their existing
custody. The Gateway checks the session before and after admitting a token,
and checks it alongside assignment, connection, expiry and withdrawal on
protected requests. When confirmation is unavailable, the existing token
cannot authenticate through that admission. The session reference is
encrypted with the admission record.

The local veterinary settlement test exercised both admissions through
the normal Gateway HTTP routes. The holder and professional initially
received the exact PDF. Withdrawal during a professional download withheld
the original, and the holder could still open it. When the Gateway could
no longer confirm the holder's session, both PDF and settlement requests
were denied. Hosted CH enrollment and authoritative session lookup remain
deployment acceptance checks.

| Scope | Gateway capability |
| --- | --- |
| `document:register` | Register linked originals or upload an original when the enrollment also allows that action. |
| `document:read-own` | Read an original held by the source organization when allowed by its enrollment. |
| `document-section:read` | Discover and read sections and classifications allowed by current section policy. |
| `document-section:write` | File an original under an approved section and classification. Registering a provider link also requires `document:register` and its underlying link capability. |
| `document:disclose` | Create or withdraw exact disclosures as allowed by the source enrollment. |
| `document:disclose-future` | Authorize future invoices for a verified supplier and an approved accounting connection. The source also needs read and disclosure management authority. |
| `document:retrieve` | Request existing disclosures for the registered ERP installation and employee. |
| `document:discover-invoices` | List permitted verified invoice entries for the authorized accounting workload and source index. |
| `document:verify-invoices` | Read the verification receipt for an exact permitted invoice representation. |
| `document:retrieve-invoices` | Download the exact original of a verified invoice for the authorized workload and source index. |
| `invoice:deliver-inline` | Send an exact PDF or UBL XML attachment as the enrolled supplier. |
| `invoice:deliver-link` | Send a locator that the trusted source can map to an approved provider original. |

To start this runtime, set `ANTIFRAUD_RUNTIME=documents`, the governed
network and the corresponding persistence enablement. Set
`ANTIFRAUD_DOCUMENT_SOURCE_MODULE` to an absolute deployment-owned module
exporting `createDocumentServiceSource(networkKind, persistence)`. It
provides current enrollment and provider resolution, the artifact and
disclosure adapters, issuer key configuration and a shutdown hook.
The module can return `linkedProviderAuthority` with protected link storage,
a current admissions reader and an approved reader factory. The Gateway
composes one manager for the invoice index, document sections and recipient
disclosures. Existing deployment modules can supply `linkedDocuments`
instead. Missing, incomplete or competing authority fails startup.

On Test Network and production, a source that enables the private invoice
index must also configure registered invoice Communications. A hosted source
with document sections must activate both registered section reads and
uploads. Automated accounting workloads must configure registered disclosure
custody. Each source is validated at startup before listening and closed
on a configuration failure. These transport checks supplement the hosted
requirements for tenant-scoped storage, scanning and upload quota.
The independent Personal and Professional Test Network deployments use the
[OVH document Gateway manifests](../deploy/test-network/README.md). The named deployments
use distinct server-owned persistence prefixes, and startup rejects a registered
invoice jobs or settlements adapter configured for another index profile.

A local
acceptance run loaded the fixture deployment module through the configured
module path, with separate provider admissions for PDF and UBL. Both
portals verified and shared the pair, and ERPNext read back the draft and
the exact private PDF. Provider withdrawal still applied after restart.
The Firestore document admission adapter lets a trusted token lifecycle
handler admit a short-lived source or accounting token and write a
revocation. It consumes the exact issuer, subject, client and token ID
binding. It stores encrypted assignment or installation references, with
a separate keyed lookup index. Each read compares the admitted identity
with the current
workforce assignment or registered accounting connection. Revocation during
authority lookup is checked again before the adapter returns an actor. The
operations collection uses a `deleteAfter` timestamp for TTL housekeeping.
The expiry rule is enforced independently of physical deletion.

The deployment-owned token lifecycle handler calls the admissions writer.
The adapter replaces the fixture token-binding lookup and reuses the existing
authority callbacks. The enrolled issuer and the organization and workforce
authorities continue to govern credential issuance and participant verification.

Automated invoice discovery uses a separate token audience, a registered
service assignment and its approved ERP installation. That assignment
identifies the source tenant and organization and the invoice accounting
purpose. Workload enrollment declares the approved discovery, verification
and download operations. Each request requires the corresponding issuer
scope, current enrollment permission and owner grant permission. New
invoices inherit the operations that were authorized on the standing rule.
An expanded workload permission requires a new owner authorization to
expand that rule. The index owner grants access to that specific workload connection
as an exact indexed invoice grant or a standing supplier rule. The Gateway
rechecks the issued original and any required receipt or service acceptance
before the workload can read. The configured document runtime requires a
protected audit writer for this capability. It records discovery, proof
and download attempts with the service as actor, and checks the grant and
token again before returning protected results. The Firestore audit adapter
encrypts the access record under the source index scope.

The local ERPNext run used an employee admission for Personal and an
independent workload admission for Professional. It read back each
purchase draft and its matching private PDF. The employee could not
open the Professional workload's invoice. While the owner grant was
active, the revoked workload token lost access and a second admitted token
continued to retrieve the same original. The encrypted audit collection
recorded the workload's discovery, verification and download attempts.

Production still requires an approved issuer, authoritative enrollment,
managed keys and provider credentials. This runtime leaves the education
and wallet service endpoints with their existing profiles.

The local HTTP acceptance used real signed JWTs from a fixture issuer.
Wrong audiences, unapproved clients, wrong keys, an identity token type,
overlong lifetimes and missing scopes were denied. Removing the token
binding during an in-flight provider read also stopped delivery. The normal runtime
served each of an individual and employee role. The real local ERPNext
journey separately verified that suspension invalidates the existing
connector token before another provider read. These checks provide
partial evidence for ASVS 5.0.0 V8, V9 and V10. They do not establish
the live issuer, token enrollment lifecycle, portal sessions or
production ASVS conformance.

[OAuth JWT access-token profile](https://www.rfc-editor.org/rfc/rfc9068.html) ·
[JWT security practices](https://www.rfc-editor.org/rfc/rfc8725.html)

## Access management from an indexed invoice

An authorized source can grant, list and withdraw exact invoice disclosures
under `/v1/document-index/invoices/{artifactId}/disclosures`. The invoice
entry fixes the source as uploaded or provider-hosted. The recipient grant
binds the selected connection to the enrolled organization, employee, role
and installation. Withdrawal is limited to the same source and exact invoice.
The owner list is private, paginated and includes grants issued through this
endpoint. Existing general document disclosures retain their existing
contract and can be revoked by their identifier. New invoice grants have
a maximum lifetime of 30 days at the Gateway. The portals default to one
day and offer one-hour and seven-day durations.

Firestore encrypts the grant record and stores protected lookup indices
for the accounting installation and the source invoice. Withdrawal removes
both lookup indices transactionally. Revocation blocks future retrieval
from the Gateway. A copy already exported to an authorized system follows
the recipient's retention policy.

## Issuer proof on a saved invoice

`GET /v1/document-index/invoices/{artifactId}/verification` checks the exact
invoice entry in the caller's private index. The document source resolves the
registered proof through `invoiceProofs` for the exact tenant, organization
and artifact. It resolves the issuer's current enrolled key independently,
recovers each bound original through its authorized source and invokes the
shared manifest and detached signature verifier. The Gateway checks the
manifest version and selected invoice representation, then checks issuer
trust again before returning a verification receipt.

The receipt records the issuer, invoice reference, manifest version and
counts of verified originals. Missing proof, unavailable trust or originals,
and failed verification have distinct statuses. The Gateway checks the enrolled
assignment and exact index access again before disclosing any receipt. It
advertises offline export only with the current export privilege. A
successful supplier signature binds the original
invoice representations and the listed fulfillment records. Independent
acceptance by the receiving party requires its own proof. In the local
Personal and Professional browser journeys, withdrawal while the Gateway
recovered the saved evidence suppressed the receipt and its invoice metadata.

Trusted document intake can invoke `registerInvoiceProof` once the
receiving tenant and organization have been resolved, and the exact original
sources are available. It verifies the shared invoice manifest with the
current issuer key and derives the PDF and XML lookup references from the
verified manifest. The
Firestore repository encrypts the proof and manifest and uses a separate
key for private lookup. It binds both representations to the same
evidence in a single transaction, accepts identical retries and rejects
conflicts without creating a partial binding. Tenant, organization,
collection and exact representation are bound to the storage context.

### Supplier review and proof submission

When the document runtime configures `invoiceIssuing.requests`, it exposes
`POST /v1/document-index/invoice-issuance/requests` for staging by approved
invoice reference and `GET /v1/document-index/invoice-issuance/requests`
for bounded discovery. Both use the live invoice issuance scope. The
approved invoice resolver supplies the exact addressed assignment,
recipient, signed-manifest input, original references and expiry. The
Gateway checks the current issuer key and all originals before accepting
a request. It returns only the persisted request reference, current invoice
label, version and expiry. Identical retries resolve to one row.

The Firestore adapter reuses the protected index used by fulfillment
requests. It stores an encrypted invoice source reference and an opaque
request identifier under the supplier employee assignment. Keyed indexes
and authenticated encryption bind the row to that scope. It stores no
document bytes or wallet material. A new version, recipient, expiry or
source binding cannot reuse the old address. Listings and signing review
reopen the authoritative approval and recheck enrollment. Deployments with
their own governed request workflow can still use the exact-reference
review path.

With `invoiceCommunications.invoiceIssuance` enabled, the Gateway stages
and lists approved requests, prepares the review, serves its manifest and
originals in 32 KiB chunks, and registers the detached proof through the
registered `POST /v1/didcomm/communications` and result exchange. Each job
contains one JSON:API operation within a signed encrypted Communication.
The manifest version and original content ID bind every chunk. Result
polling reopens authorization and reads the authoritative committed state
without registering the proof again. This profile denies the direct
issuance routes.

The local HTTPS and Firestore emulator test exercised staging, directory
read, exact review, proof registration and replay. Withdrawing the seller
approval denied retrieval of the stored review, original and registration
reply while preserving the committed buyer proof. The Node SDK candidate
selected this transport when supplied with registered custody, rebuilt
the manifest and multi-chunk originals, and recovered the same proof.
The Professional worker connects the seller and buyer through their
registered custody bindings and checks SDK support before Checkout. It
filed a previously paid SOS Order from the local Stripe Sandbox run,
registered the proof through encrypted HTTPS, and read back the exact
three originals before confirming. The ERPNext worker then imported the
same PDF, UBL and receipt and returned the same draft on replay. The
local test used an installed immutable SDK candidate and independently
scoped synthetic issuer and buyer authorization. It withheld filing
after the seller enrollment was withdrawn. The OVH portal requires the
deployment-owned
`PROFESSIONAL_STRIPE_INVOICE_AUTHORITY_MODULE` to resolve the enrolled
seller, signing authority and buyer before a paid Checkout can proceed.

The trusted deployment module can export the two handlers returned by
`createProfessionalLicenceInvoiceAuthority`. Its active enrollment reader
supplies the enrolled issuer assignment, the purchase organization, the
recipient index and intake address, the registered custody callbacks and
the current enrollment revision. The Offer authority approves the exact
issuer and buyer at Checkout readiness and before issuance. The payment
resolver and protected approval writer complete the authority. Readiness
requires registered custody and returns only the enrolled destination to
the portal worker. Delivery reopens that enrollment, checks the selected
invoice and Offer, and withholds approval if the enrollment changes.
Provider credentials and signing custody remain in their trusted callbacks.
For newly created Sandbox offers, the deployment can configure
`verifyOpenCheckout` on the mounted issuer authority. The authenticated
portal supplies the exact offer and Checkout session, quantity, total in
minor units and currency. The authority derives the buyer tenant from its
registered purchase recipient and rereads enrollment after verification.
Use `verifyOpenStripeCheckout` with the Stripe test credential belonging
to the enrolled issuer. It reads the exact open, unpaid session and
checks its buyer, offer, quantity, total and currency. This is a
provider read in the issuer runtime. The registered Antifraud Gateway
transport still uses encrypted POST. Issuance requires a separate
confirmation and verified paid receipt.

The Professional portal also sends the exact hosted Checkout address to the
issuer before releasing the redirect. The Stripe verifier binds it to the
test-mode session path and compares the complete address returned by Stripe,
including its opaque fragment. A missing or different Stripe URL withholds
the redirect in this path.
[Stripe Checkout Session attributes](https://docs.stripe.com/api/checkout/sessions/object)

The live readiness check used the mounted issuer and Professional invoice
module with a new synthetic CAD 2.50 Checkout. It matched the exact offer
for two seats, refused a different buyer, offer or total, and withheld
readiness after the session expired. The paid-session verifier rejected
the open session. No payment was made during this readiness check.
Connect the mounted issuer's `readApprovedInvoice` to the protected approval
reader returned by `createFirestoreInvoiceIssuanceApprovals`. The signing
operation requires issuance to have been prepared for the current delivery.
It checks the approved seller assignment, buyer, exact manifest bytes and
version before calling the signer. It releases the resulting proof only if
the same approval and enrollment remain current after signing.
The same module served readiness and issuance in the local Gateway
acceptance with the recorded paid Sandbox Order. Withdrawal of the buyer
or issuer withheld further delivery, and retargeting the intake withheld
filing before payment verification. With the original enrollment restored,
ERPNext read the same three invoice originals and recovered the same draft
on replay. The worker is launched as a separate process with the configured
`.cjs` authority module. The local test uses private parent-child IPC
to supply its registered custody and enrollment operations. Stripe's
Sandbox credential remains in the issuer process. The mounted module
opens the same registry for readiness, delivery and replay. For the local paid integration, the Professional delivery module calls that
worker over an owner-only Unix socket. The bridge exposes invoice readiness,
delivery and runtime validation to the local portal. It forwards only those
operations and returns a generic denial if the worker withholds delivery.
The protected Gateway requests still use registered encrypted POST. The
integration reuses an existing paid Sandbox checkout. The ordinary browser
purchase and hosted enrollment and provisioning retain their own gates.

For a trusted issuer integration, `createFirestoreInvoiceIssuanceApprovals`
provides the addressed `requests` dependency. Its host-side writer records
a decision for the exact invoice, seller assignment, enrolled buyer, originals
and expiry. The host supplies the current approval and withdrawal authorities.
The adapter reopens both the decision and the protected row before releasing
an approval. A withdrawal leaves the previously registered proof intact and
prevents reopening or signing again through the withdrawn approval.
The trusted issuer adapter can call `createProfessionalLicenceInvoicePreparer`
with the currently enrolled issuer, the buyer's purchase reference and the
buyer's Antifraud index. It requires an independent decision for the exact
Checkout session, Offer, buyer, payment facts and three original content IDs.
It constructs the existing PDF and UBL signing manifest and passes it to
`createFirestoreInvoiceIssuanceApprovals`. The payment receipt is bound to
the decision and separately verified on recipient readback. The provider
decision supplies a stable reference and validity for idempotent retries.
The integration process calls this writer directly. The deployment binds
the delivery address separately from the identifier of the buyer's internal
record. Both come from the current enrollment.

The 2026-12-30 UTC local recheck used a retained paid Stripe Sandbox session
and the matching SOS Order. The Professional worker withheld filing before
approval and replayed delivery against the same protected approval. ERPNext
recovered the original PDF, UBL and payment receipt, reused the same draft
and lost access when the purchase document grant was withdrawn.

For paid Stripe Sandbox licences, the trusted issuer can use
`createStripeSandboxLicencePaymentResolver` as the preparer's payment
decision reader. Configure it with the authoritative exact-invoice
approval reader and a restricted Sandbox credential reader in the issuer
runtime. It requires an active decision before it reads Stripe, checks
the paid Session against the Offer, purchase organization, amount and
currency, and rereads the same decision before permitting issuance.
It returns only the approved decision reference and expiry.
After preparation, the signing and delivery lease stays bound to that exact
Offer. The authority rechecks Offer authorization when it reads the signing
approval and before returning the proof. Withdrawing the Offer at this point
withholds a new signature and further delivery. The focused authority test
proves withdrawal after preparation with the issuer enrollment still active.
[Stripe Checkout Session retrieval](https://docs.stripe.com/api/checkout/sessions/retrieve)

The adapter stores encrypted decision and manifest metadata. The issuer and
recipient document providers remain responsible for the original files.
The local Firestore emulator test uses the real signing routes and registered
proof repository. Acquisition of the seller's order and the partner
onboarding are separate gates.

In the local Chrome acceptance, Professional staged a request for each
buyer's filed invoice. A fresh Gateway and Firestore client discovered
the same request in the supplier inbox before any signing operation.
The protected collection contained only the tenant-scoped encrypted
row and authenticated index fields. The two buyer journeys each reached
a real ERPNext draft after independent recipient acceptance.


A configured document runtime can enable `invoiceIssuing` for an
authoritative addressed issuance source and an enrolled organizational
signer. `GET /v1/document-index/invoice-issuance/{id}/signing-request` requires
an active supplier employee, the exact addressed assignment and the
`invoice:issue-proof` token scope intersected with current enrollment.
The response contains the canonical manifest payload, its version,
the enrolled key identifier and the exact protected originals for review.
Manifest and original bytes are base64 in this private response. The
cumulative original size limit is 32 MiB. The response is not cacheable.

`POST /v1/document-index/invoice-issuance/{id}/proofs` accepts only
`manifestVersion` and a detached `proof`. The server resolves the
recipient, invoice, originals and participating organization independently
of the request body. The signer and the recipient's issuer trust must
pin the same organization key. The normal registration verifier checks
the exact manifest, signature and complete originals. The Gateway rereads
the originals and rechecks current token authority, assignment, request,
recipient, source selection and organization key before binding. It
returns a receipt only after reading back the same protected proof from
both the PDF and XML entries. Exact retries are idempotent.
A supplier proof identifies the issuer and exact artifacts. Independent
receiver acceptance remains a separate check before accounting import.

A separately protected supplier test session completed issuance over the
configured Gateway for invoices filed through both actual buyer portals.
The token without invoice issuance scope and the buyer's token were
refused. The supplied detached ML-DSA-65 proof was refused when the
fixture organization key enrollment was withdrawn. With the enrollment
active, the same exact proof bound both originals, survived a new Gateway
and Firestore client, and remained valid for the accounting import after
the separate recipient acceptance. ERPNext read back each draft and its
private attachment. The same accounting connection lost access after
withdrawal. This exercises local portions of ASVS V8, V9, V11 and V14.

The Professional Documents panel also completed this journey in Chrome
through its same-origin BFF and the high-level SDK. The enrolled supplier
opened each addressed request, downloaded three exact originals and
explicitly approved the reviewed version. Withdrawing the enrolled key
before the click blocked approval before the wallet call. Restoring
enrollment allowed issuance and an exact retry from the same wallet
fixture. After restarting the Gateway, both buying portals verified the
persisted issuer proof and separately approved delivery. ERPNext created
two drafts and returned both private attachments before access was
withdrawn. The run used synthetic sessions and key enrollment with
Firestore emulation. A production source for addressed issuance
requests, actual wallet authorization and Test Network remain open.

The local browser journey used a synthetic ML-DSA-65 supplier proof. The
intake used the uploaded PDF, the linked Universal Business Language XML
and one delivery receipt. After registration, the Gateway reopened with
a new Firestore proof client. Personal and Professional verified the
persisted evidence from either saved representation in their ordinary
document screen. A different owner received 404. Changing the provider
XML bytes prevented verification even when starting from the uploaded
PDF. In the same journey each portal shared the originals with ERPNext,
verified a draft purchase invoice and withdrew the connection's access.

The emulator contract also covers concurrent identical writes, an
incompatible write with a different XML, lookups under a different
organization or tenant, and the rejection of ciphertext copied from
another protected reference. This is local evidence. Production still
requires real issuer enrollment, a production source for the authorized
issuance request, deployed custody and network acceptance.

### Require recipient acceptance of delivery or service

A governed invoice deployment can supply `fulfillmentAcceptance` under
`invoiceProofs`. The deployment resolves which exact linked originals the
transaction requires and who was authorized to accept them. A requirement
must match a receipt or service acceptance in the verified issuer manifest.
An explicit empty policy permits a transaction without acceptance. An
unavailable policy denies a verified result.

The receiving party signs a separate canonical statement for the exact
original, purpose, supplier and receiving party. The authority supplies
the currently enrolled receiving key independently of the proof.
The Gateway checks the original, requires a key distinct from the
supplier's and rereads the keys and governing policy before returning a
verified result. Encrypted acceptance records are separate from the immutable
supplier proof, so authorized intake can attach an acceptance before or
after the invoice is filed. A proof does not establish that someone had
authority to submit it. Production intake must use enrolled receiving
authority and governed submission.

#### Review and sign as the recipient

A document runtime can configure `fulfillmentSigning` with a trusted
request resolver, recipient key resolver, original reader, shared
acceptance encoder and verifier, and private acceptance repository.
`GET /v1/document-index/fulfillment/{requestId}/signing-request` serves the
exact original and its canonical signing statement to the active addressed
assignment. `POST /v1/document-index/fulfillment/{requestId}/proofs` accepts
one detached proof. The request identifier is only a locator. The issued
token also needs `fulfillment:accept`, intersected with the actor's
enrolled capability, and the trusted request must still address that
tenant, organization, person and assignment.

Personal and Professional share the acceptance panel. It opens the exact
original and lets the recipient confirm the delivery or service. The
same-origin portal route reopens the current review and binds approval
to the exact payload before invoking the enrolled wallet adapter. Only the
wallet signs. The Gateway rechecks the source, assignment and enrolled
key before committing and reads back the immutable proof. Exact retries
are recognized. A conflicting proof is refused. A request can be signed
before the invoice exists.

The local browser run opened both addressed requests with signed fixture
sessions and downloaded the exact receipt originals. A different tenant
was denied. Each explicit receiver confirmation made exactly one call to a
separate ML-DSA-65 wallet fixture. The Gateway committed the proofs through
the normal route and an authorized accounting connection imported a real
ERPNext CAD 129.00 draft. It recovered the same draft on retry and lost
access after withdrawal. The wallet fixture kept its private keys outside
both portals and the Gateway. This provides partial local ASVS V8 and V11
evidence for the review, approval and storage boundary.

#### Issue a request from an approved order

The registered Gateway uses encrypted DIDComm over POST for both supplier
and recipient. Its JSON:API Communications carry the operation, and the
encrypted response carries authorized chunks of the exact original. The
plain HTTP routes described in this section are for local fixtures with
the registered profile disabled.

The configured local test used the shared SOS Vault implementation with
PostgreSQL. The supplier issued a request from an approved order, and the
receiver used the packed SDK through the shared server handler to open the
original and submit an ML-DSA-65 signature. A new runtime recovered the
request and checked the persisted acceptance through the invoice validation
policy. Tests also exercised exact retries, rejected a foreign recipient
and denied the plain HTTP routes on the registered profile. The deployed
order authority and portal dependency pins still require acceptance.
[Configured fulfillment test](../test/firestore-invoice-index.emulator.mjs)

The next local run opened the actual Personal and Professional Documents
workspaces with the same packed SDK and separate configured Gateway profiles.
The enrolled supplier issued the request from the approved order. The
addressed receiver downloaded the exact original and confirmed the signature
in the browser. The supplier was denied when it attempted to open the
receiver's review. All BFF requests to the Gateway boundary were encrypted
POST over HTTPS in the test. After each Gateway restarted, an independent
PostgreSQL Vault client recovered the exact proof and the invoice policy
verified the acceptance. The actors and order authority were synthetic.
[Browser fulfillment journey](../test/helpers/fulfillment-portal-browser.mjs)

A deployment can configure `fulfillmentRequests` with a trusted order
resolver and a protected request repository. A supplier with active
`fulfillment:request` authority sends only an order reference to
`POST /v1/document-index/fulfillment/requests`. The Gateway resolves the
approved source, receiving organization and assignment, exact original and
expiry from the current order. It checks the original and rechecks order
and actor authority before storing the request. Repeating the same order
version returns the same request.

The recipient opens the inbox through
`GET /v1/document-index/fulfillment/requests` with `fulfillment:accept`.
Firestore seals the request and protects the tenant, organization, person
and assignment lookup. The inbox receives a small summary and no original
bytes. Listing and signing reread the order authority. Expiry or
reassignment suppresses the previous request. The original can remain
with the authorized supplier while the recipient reviews it through the
addressed request. Acceptance is still recorded under the receiver's
scope. Production integrations must supply authoritative order records and
enrollment decisions.

In the local browser run a supplier created two addressed requests
before the recipients filed the invoices. A new Gateway instance served
each request through its recipient's inbox. Both recipients downloaded
their own original from supplier custody and used independent wallet
fixtures to register their acceptances. The authorized ERPNext connector
imported both invoices as drafts and lost access after withdrawal.
The Firestore emulator showed two protected request rows and the
bounded lookup test denied each wrong assignment dimension. This provides
local evidence for the ASVS V8 authorization and V14 protected storage
boundaries. The authoritative production order adapter and live
organization enrollment are pending.

##### ERPNext as a fulfillment order source

The Node SDK `createErpNextDeliveryEvidenceReader` reads a submitted Sales
Order and submitted Delivery Note through Frappe's REST API. The deployment
supplies the approved installation, expected company and customer, exact ERP
identifiers and previously bound original digest. The connector checks that
every delivery line references a line in the same order and that the File
record marks the PDF private and attached to that Delivery Note. It reads
the original through that same ERP installation and recomputes its content
identifier. Returns, cancelled documents, unrelated attachments, changed
bytes and unavailable ERP permissions yield no evidence.

The connector accepts a server-managed API credential and fixed HTTPS ERP
origin. The browser supplies the order locator only. Current receiving
assignments and external customer-to-organization mappings remain in the
governed application. A Delivery Note supports dispatch provenance. The
recipient separately signs acceptance through the normal Antifraud workflow.

The local end-to-end run checked ERPNext 16.64.1 on Frappe 16.68.0.
A dedicated read-only connector read two submitted Sales Orders, their
Delivery Notes and two private recipient acknowledgement PDFs attached
in ERPNext. Both Personal and Professional then reviewed and signed the
exact PDF available from that installation. The submitted order and
delivery read preceded filing the invoice. Both accounting imports
produced drafts with exact PDF readback. ERPNext denied the unassigned
role and the connector's attempted write. Cancelling either Delivery Note
stopped its existing Antifraud signing request. The local partner-to-customer
and employee-to-assignment bindings were synthetic. Production enrollment
and the real server-managed counterpart mapping remain acceptance gates.

[Frappe REST API](https://docs.frappe.io/framework/user/en/api/rest) ·
[ERPNext Delivery Note](https://docs.frappe.io/erpnext/delivery-note)

The owner receipt shows how many linked originals have independent
recipient acceptance when a policy was evaluated. An eligible accounting
disclosure returns only the exact invoice identifiers, verification status
and optional acceptance count. A connector requiring acceptance must check
the count for both representations and recheck before import. An offline
verifier can check recipient acceptance when its saved package includes
the separate signed acceptance policy and proofs.

The local browser journey exercised this policy with separately signed
ML-DSA-65 supplier and recipient statements for a delivery receipt, from
both Personal and Professional. The enrolled accounting connector was denied
while recipient acceptance was absent and again while its receiving key
was withdrawn. After acceptance it matched the UBL receipt reference, read
back a real ERPNext CAD 129.00 draft and private PDF, and recovered the
same draft on retry. The owner withdrew both disclosure grants and the
same connector lost access. The journey used synthetic enrollment,
an authenticated loopback provider and encrypted Firestore emulator
records.

A follow-up local browser run used submitted ERPNext sales invoices and
their private PDFs as the supplier originals. Personal independently signed
a delivery receipt. Professional independently signed a sample service
acceptance document. Both recipients checked the organization proof, the
exact PDF and UBL XML, and the associated acceptance. The accounting
connector refused import before acceptance and while the receiving key
was withdrawn. Once eligible, each invoice produced one purchase invoice
draft with authoritative ERPNext readback of the original PDF. A retry
returned the same draft. Each portal downloaded and verified its offline
package and withdrew the same connection's access to future retrieval of
the shared originals. The test ended at the accounting draft stage.

This is partial local ASVS V5, V8 and V11 evidence. The run used synthetic
enrollment and Firestore emulation. Live organization enrollment,
authoritative request creation and network acceptance remain open.

### Verify invoices across issuer key rotation

A configured invoice verification source can provide
`invoiceProofs.resolveTrustedIssuerKey(issuerReference, scope, keyId)`.
It must return the currently trusted public verification key for the exact
issuer, buyer tenant, buyer organization and key identifier, including a
prior key retained for historical verification. The detached signature
header supplies a lookup identifier. Authority comes from the configured
directory and the signature still covers the original manifest and files.
An unknown, withdrawn or mismatched key does not fall back to the active
signing key. Existing deployments without the historical resolver keep
their single-key verification behavior.

A trusted enrollment service can use `createFirestoreInvoiceIssuerTrust`
to supply both Gateway resolvers. Its authority verifies the exact
controller decision and buyer's current issuer admission and supplies
enrolled public keys. The protected record binds the issuer, buyer tenant
and organization, selected active key, and historical key thumbprints
and dispositions. Firestore stores encrypted policy with a keyed lookup.
It has no signing credentials or document contents. Key bytes are read from
the enrolled issuer directory and matched against the stored thumbprint.

An activation uses the current revision, or null for a new issuer
binding. It selects a newly enrolled key and retains the previous one for
historical verification. A revocation uses the current revision and
permanently withdraws that key in the buyer's scope. If it was the active
key, the scope has no active issuing key until a new enrollment.
Concurrent decisions against one revision cannot both commit. An exact
retry of the latest decision returns its revision. Other stale decisions
must reconcile with the protected record. A revoked key identifier
cannot be activated again, and registering the same public key under a
different identifier does not bypass the withdrawal. The Gateway checks
current issuer admission, matching enrollment and persisted trust on
each affected verification request. Both local portal journeys loaded
this registry through new Gateway instances after rotation and again after
withdrawal. Each recovered the original in ERPNext after rotation and was
denied a new offline package after withdrawal, even though the source
original remained readable. The enrolled keys and controller decisions
in the external source were synthetic.

The issuance source continues to select the current organization signing
key through `resolveTrustedIssuer`. It rechecks signer authority after
the final approval callback, before writing a proof. Before enabling
historical verification, confirm that stored proofs have a protected key
identifier and that the authority has the exact historical key and its
current disposition. The directory must preserve the distinction between
a rotated key permitted for historical verification and a revoked key.
Offline exports ask the status authority about the actual verification
key. A previously downloaded package has the freshness of its saved
snapshot.

Both local portal journeys rotated a synthetic issuer's active key after
registration. The original ML-DSA-65 proof still verified with the trusted
historical key. Both exported an offline package and completed exact
private PDF readback in ERPNext. Removing historical trust blocked ERP
verification and discovery and prevented a new offline package. The
deployed issuer directory and status authority remain separate gates.

### Future billing evidence for insurance

Keep the accepted agreement version, the order and proof of fulfillment
as distinct evidence. A future insurance issuance policy can require the
agreement and effective coverage for the charged period. In UBL the
invoice issue date is `cbc:IssueDate`. The invoiced period can use
`cac:InvoicePeriod` for the invoice or for its individual lines.
A known date of actual supply or completion can use
`cac:Delivery/cbc:ActualDeliveryDate`. An order, despatch advice or
receiving advice can be referenced where appropriate. The current ERPNext
MVP projects the invoice issue date and supported evidence references.
Period-based insurance authorization belongs to the later flow.
[UBL invoice issue date](https://docs.peppol.eu/poacc/billing/3.0/syntax/ubl-invoice/cbc-IssueDate/) ·
[UBL invoice period](https://docs.peppol.eu/poacc/billing/3.0/syntax/ubl-invoice/cac-InvoicePeriod/) ·
[UBL line period](https://docs.peppol.eu/poacc/billing/3.0/syntax/ubl-invoice/cac-InvoiceLine/cac-InvoicePeriod/) ·
[UBL actual delivery date](https://docs.peppol.eu/poacc/billing/3.0/syntax/ubl-invoice/cac-Delivery/cbc-ActualDeliveryDate/)

### Prepare an offline copy

The saved invoice offers a printable signature annex alongside the
offline package. `GET /v1/document-index/invoices/{artifactId}/offline-package?format=proof-annex`
applies the same current export authorization and proof checks. The PDF
prints one signature pair per page for the issuer and each required
recipient acceptance. Each page names the invoice version. The PDF
contains the detached proofs. Open the separate saved package to verify
the original documents and consult the signed trust snapshots.

A registered Gateway can enable `invoiceCommunications.invoiceAnnex`.
It then uses its encrypted submission and result POSTs to retrieve the
printable PDF. Send one `InvoiceIndex` entry with
`read-indexed-invoice-annex`, its logical `GET` method, the selected invoice
artifact ID, exact manifest version, `a4` or `letter` and a 32 KiB-aligned
offset. Each reply carries the complete PDF content ID and one binary
attachment. The client checks the complete digest before returning the PDF.
The profile disables the direct printable GET.

An independently configured `invoiceCommunications.invoiceOfflinePackages`
profile serves the companion JSON through the same two Gateway POSTs. A
single `InvoiceIndex` preparation binds the artifact, manifest version and
current protected status snapshots. Use
`prepare-indexed-invoice-offline-package` with logical `POST`. The result
identifies the export handle, expiry, byte count and exact content ID. Read
each advertised 256 KiB slice with `read-indexed-invoice-offline-package`, logical
`GET`, the same artifact and manifest version, the handle and offset. The
client checks the complete digest before returning the JSON. The profile
disables the direct JSON export GET. Only replies to the admitted offline-chunk
operation can use the 768 KiB encrypted envelope limit. Ordinary replies
retain the 128 KiB limit. Both limits apply to the sealed response.

A local HTTPS comparison used a synthetic verification package of about
2.37 MB. Increasing the slice size reduced its download from 73 encrypted
replies in 27.4 seconds to 10 in 6.8 seconds. The same run verified the
complete archive digest and blocked stale authority and withdrawn access.

The configured Gateway supplies the host's Confidential Storage Vault and
independent encryption and blind-index keys. It stores the publication and
parts in the `invoice_offline_exports` and `invoice_offline_export_parts`
Vault sections. A committed pointer exposes one immutable encrypted export
after all parts are durable. The owner assignment, enrolled client and key
revision bind every read. A retry returns the same package. Each export
expires independently and the Vault retention pass removes expired rows.
Requests recheck current issuer and fulfillment authority and reject stale
policy revisions before returning any sealed result. An authorized download
can then be read offline until its signed trust policy expires.

The named-runtime integration reopened the same archive through independent
Firestore Vault and PostgreSQL Vault clients. A foreign host and a different
assignment could not recover it. The run checked physical expiry in each
Vault section and verified that the old direct collections stayed empty.

The local HTTPS and Firestore runs verified exact reconstruction across
independent clients, denied changed enrollment and expired exports, and
detected modified ciphertext. The real browser runs used both Antifraud
portals to retrieve the matching JSON with both signed originals and the
issuer proof. A foreign session and a withdrawn session were denied.
The 2.50 CAD ERPNext receipt and invoice readback passed in the same
composition. These runs provide local evidence for ASVS 5.0.0 V8
authorization, V12 transport and V14 data protection.

The configured HTTPS test verified both paper sizes, rejected a different
manifest version, and withheld a previously sealed reply after the issuer or
holder lost authority. The local Chromium run downloaded both PDFs from each
real Antifraud portal using the exact verified manifest version and compared
the downloads byte for byte. A copied URL failed under a foreign holder and
after session withdrawal. The trace from the BFF to the Gateway contained
only the registered submit and result POSTs. The browser's same-origin
download remains a GET. This supplies local ASVS 5.0.0 V8 authorization and
V12 transport evidence for the tested connection.

An independent macOS decoder recovered both exact signature halves from A4
and US Letter at 203 and 300 DPI with networking denied. It used generated
print rasters. Physical printer and phone camera acceptance remain open.

Both local portal candidates downloaded two-page A4 annexes for ERPNext
invoices. The verifier recovered both codes for each signature from
200 DPI PDF rasters, matched the exact detached signatures, and checked
the original and acceptance with those recovered codes. An original that
changed at its provider prevented a new annex. Physical print and phone
camera acceptance remain open.


Use `createInvoiceOfflineStatusAuthority` in the server-side document
source to provide the issuer and fulfillment status callbacks. Its issuer
lookup can use the protected historical issuer registry. Its separate
fulfillment lookup must independently derive the current required
receiving parties and enrolled keys for the exact buyer and manifest
version. The source provides a current status policy containing the trust
scope, revision, absolute expiry and pinned public authority key. Supply
the shared invoice and fulfillment snapshot codecs and a managed detached
signer for that authority. Keep the signing credential with the designated
signer.

For an OpenBao Transit deployment, `createOpenBaoOfflineInvoiceSigner`
can supply `signDetached`. Configure the trusted HTTPS origin, Transit
mount, dedicated ML-DSA-65 key name, exact key version and status
verification key identifier. Supply a token scoped to update the exact
sign path. Keep key administration and public key enrolment with the
operator. Only the protected status bytes go to Transit for signing.
The composing authority verifies each proof against its independently
pinned public key. Re-enrol that pin and version before selecting a
different signing key. See [OpenBao Transit](https://openbao.org/docs/secrets/transit/)
and the [Transit signing API](https://openbao.org/docs/next/api/secret/transit/#sign-data).

The local OpenBao integration gate uses a disposable, loopback-only
service. Set `OPENBAO_TEST_ORIGIN`, `OPENBAO_TEST_JWK`,
`OPENBAO_TEST_TOKEN` and `OPENBAO_TEST_UNASSIGNED_TOKEN` in the local test
environment. Configure version 1 of the `invoice-status` ML-DSA-65 key at
the `transit` mount. Use the version's public JWK with an explicit
`kid`, an exact-path signing token and a separate token with no signing
access. Run `npm run build`, then
`node --test test/openbao-offline-invoice-signer.live.mjs`.
The probe checks both status profiles, a payload over 64 KiB, independent
signature verification, and scope and key-version denials.

Both real local portals downloaded issuer and acceptance status snapshots
signed by OpenBao Transit 2.7.0. The independent verifier checked each
package against the public pin. An in-flight revision change withheld
export, and a new request obtained the updated snapshots. ERPNext read
back the exact invoice PDF. The signer ran in the disposable local lab.
The Test Network signer and credential source still need enrollment and
acceptance.


The Transit adapter is a local reference for the server-side signature on
an offline trust snapshot. The independent signer boundary follows the
same custody pattern as the SOS Gateway isolated signing pilot. SOS uses
its private signer to issue organization credentials. Antifraud uses a
separately authorized status key to attest to current invoice issuer or
recipient acceptance trust. The user's signing wallet and its credential
issuance and presentation flows remain their own trust boundary. A shared
deployment pattern must keep each service identity, signing purpose and
key separate. The local Transit run provides evidence about that key and
its restricted signing permission. A target deployment still requires
its own ownership, hardware custody where required, transport,
key recovery and authorization evidence.

The adapter sets issuance time and limits expiry to the earlier of the
policy deadline and the configured snapshot lifetime. It verifies that
the signer returned a detached signature for the exact encoded snapshot
and pinned key. It rechecks the source trust and policy after signing.
A missing lookup, changed authority, expired policy or mismatched
signature withholds the snapshot and prevents the Gateway from exporting
the package. The verifier's independent trust pin and freshness policy
still govern how long a saved package can be used.

In both local browser portals, changing the status policy during signing
withheld the in-flight download. A new request downloaded a complete
package with both status snapshots signed at the new revision and a
configured five-minute validity window. The independent verifier checked
the invoice and the receiving party's proof. These runs used synthetic
status authority enrollment with the real local ERPNext originals.

An offline deployment with `readOfflineFulfillmentStatus` issues
`offline-invoice-package-v2` after verifying the full current transaction
requirements. The status authority signs the exact invoice manifest version
and entire required set, including the current independent recipient keys.
The Gateway rechecks receiving authority and requirements after requesting
the snapshot and before releasing the package. The reader pins its trust
authority independently, tests revision and validity using the device clock,
and verifies the exact originals and signatures. It can also use a separate
printed QR pair for a recipient acceptance. A strict reader with
`requireFulfillment` rejects a supplier-only package. Offline verification
reflects the last trusted snapshot and cannot observe revocations made
while disconnected.



The invoice owner or authorized worker can download an offline package
from the private index after checking the issuer proof. The token scope and
live assignment must both include `document:export-offline`, in addition
to read access to the exact invoice. The Gateway checks each original in
the manifest, verifies the issuer proof and requests a signed status
snapshot from the configured status authority. It checks current
issuer trust and the requesting owner or worker assignment again before returning an
attachment. The ordinary recipient disclosure route cannot export the
owner's evidence package.

In the local acceptance run both portal sessions exported the complete
package. Expo Web verified it after browser networking was disabled and
accepted the recipient QR pair recovered from a 200 DPI print raster. The
reader rejected the other invoice's QR pair, a different trust scope and a
supplier-only downgrade while acceptance was required. This run used
synthetic authorities, approved loopback originals and a local encrypted
index. Native camera results and production trust provisioning are still
required.

The supplier-only `offline-invoice-package-v1` JSON attachment contains the exact
originals, manifest, detached proof and the signed issuer status. File
bytes use padded standard Base64. The portable verifier needs an already
pinned authority for the expected trust scope. Contents in the download
cannot establish that authority. This file contains confidential originals
and must be stored with the same care as the source invoice. The Expo
verification screen opens it as a transient local input. Download and
verification exercise different authority boundaries. An authorized local
copy can still be checked without contacting the Gateway under the saved
issuer status policy.

The local browser journey downloaded the package from each portal. Expo
web opened those actual downloaded files with the browser offline,
verified their PDF, XML and delivery receipt, and denied the package from
the other configured trust scope. A changed provider copy also prevented
a new package download. The local test used signed synthetic status
snapshots. Hosted status authority onboarding and native acceptance are
pending.

A follow-up built both Expo Web variants from archived Git source with an
immutable local data package. Once disconnected, each browser opened the
package from its ERPNext-issued invoice and verified three originals.
Personal verified delivery acceptance and Professional verified service
acceptance. Each browser verified the pair of codes recovered from a
200 DPI raster of the printable recipient annex. The browser rejected
another invoice's recipient pair, the other edition's trust scope and a
package without the required recipient acceptance. Code entry used the
paste control. The physical paper and native camera tests remain open.

### Accounting verification before draft import

With registered delegated invoice Communications enabled, the accounting
installation verifies a grant with `verify-disclosed-invoice` over encrypted
HTTPS POST. The Gateway checks the installation, assignment, role, expiry and
withdrawal again before returning the result. A verified result includes the
exact artifact and manifest version. It does not include issuer keys, signature
bytes or information about unrelated grants.

On this profile the direct disclosure verification and checkout receipt GET
routes return 404. The ordinary direct file route serves authorized documents
outside the invoice index. It checks the source index before reading and before
returning bytes, including when the grant came from the general file-sharing
route. Registered installations recover PDF and UBL originals through
version-pinned `read-disclosed-invoice-chunk` operations.

The configured HTTPS and Firestore integration checks an ordinary file grant
and a generic grant over an indexed original using the same delegated
professional. It also checks that the exact ERPNext workload credential
gets 404 on the direct verification, original and checkout-receipt routes.
The same installation opens the originals through encrypted Communications,
and withdrawal stops new receipt retrieval and import.

The proof-required ERPNext pilot obtains both receipts with the enrolled
accounting credential. It requires the same verified manifest version
for the PDF and XML, then retrieves the originals through the registered
encrypted exchange and checks their exact content identifiers.
A missing, unavailable, failed or mismatched proof stops draft import.
Withdrawn grants lose proof and file access. The pilot runs the connector
outside ERPNext and leaves purchase invoices as drafts.

The [accounting worker example](../examples/erpnext/README.md) now
connects these checks to the ERPNext draft and private file writes. It
rechecks the exact authorized pair before creating each record. If the
connection loses access after a draft is created, an attachment is
withheld. An authorized retry recovers the same draft.

The connector also runs with only the approved installation configuration.
It discovers eligible invoice pairs across the current disclosure pages
and selects those for the configured source organization. Each pair
passes through the same per-write authorization and readback. The run
reports confirmed and unconfirmed counts. It exits unsuccessfully if any
selected pair could not be confirmed, after attempting the other pairs.
An exact invoice version remains available for individual reconciliation.

Browser run `261228-utc-025421` invoked the CLI without a manifest
version in both portal journeys. The interactive Personal installation and
the Professional workload each confirmed one unpaid ERPNext draft and read
back the exact private PDF and UBL originals. After the owner withdrew the
standing rule in each portal, the same credentials found zero eligible
pairs and the previous proof and download requests were denied. This run
used real local ERPNext and laboratory identities with emulated Firestore.

Browser run `261228-utc-022926` exercised the repository worker with both portals
against local ERPNext. Withdrawal after draft creation left the draft
without attachments. Two authorized retries then recovered that draft and
ERPNext returned both exact private originals. Controller, issuer and
recipient enrollment used synthetic test data.

An accounting client can ask for `?representation=1` on the verification
route to learn the signed role of the exact authorized original. The only
roles returned are `invoice-pdf` and `invoice-ubl`. Existing callers receive
the same receipt when they omit the query. Other original identifiers remain
private. Signed role evidence lets the SDK group the authorized list by
source organization and exact manifest version. It offers a pair only when
both representations are present and the current receiving policy was
evaluated. The connector can use that discovery on every accounting cycle.
It checks both live grants before and after retrieving the bounded originals
and parsing the UBL. This uses exact grants already authorized by the owner.

For a large accounting installation, request
`GET /v1/document-disclosures?page=1` and continue with the returned
`cursor` alongside `page=1`. Each page processes at most 25 candidate
grants. A page can be empty because of assignment, expiry, issuer proof
or withdrawal checks. Continue while it supplies a cursor. The Gateway
binds the cursor to the tenant and installation, and checks current
authority before returning each page. Group PDF and UBL representations
across pages by source and signed invoice version. The SDK rechecks both
grants when preparing the draft. Start the next accounting scan from the
first page to include grants filed during an earlier scan. Existing clients
can still request the original unpaged list.

The [ERPNext destination example](../examples/erpnext/README.md) includes
an HTTP transport for the configured installation and its own accounting
credential. The transport denies redirects, restricts calls to the draft
and attachment resources, and bounds response reads. The example uses
unique destination fields to converge simultaneous deliveries on one
draft and one private PDF. It binds the first approved manifest version to the supplier
invoice identity in the destination Company. It reports a conflicting
version or an existing unbound supplier bill for reconciliation. A retry
after a draft succeeds and the attachment fails can complete the existing
draft. It cannot silently change the approved invoice or PDF. The local
browser runs used real ERPNext supplier invoices in both portals. For each
invoice, two independent destination requests waited for each other before
creating the draft and before creating the attachment. The site returned
one draft and one private PDF with exact byte readback. A new attempt after
withdrawal could no longer read the two source representations.

When the accounting destination retains both authorized originals, the
ERPNext adapter also attaches the verified XML as a private file. It
uses a separate stable identity for the UBL. For each portal's invoice,
a local TLS-backed ERPNext run reopened the existing draft and PDF, then
applied two concurrent XML imports. The resulting draft held one PDF
and one UBL, both read back byte for byte. The unassigned ERPNext role
was denied access to both files.

The destination importer fixes the ERPNext write to draft and unpaid
status and rejects caller-supplied document or payment controls before
contacting ERPNext. It also checks the saved state before handling either
original. In the local TLS run, ERPNext stored a fresh synthetic draft
with those exact flags and both private files. A retry recovered the same
record. The existing drafts from both portals were also read back through
the updated connector.

The destination adapter also compares the ERPNext draft's mapped lines,
defined tax rows and calculated payable amount before accepting an import.
A concurrent edit in ERPNext can make a draft ineligible for completion.
It stays available for reconciliation. In the local ERPNext sandbox, a line
edited to preserve the same total blocked attachment. Restoring the approved
line let the next attempt complete the same draft and read back the exact PDF.

The local browser journey granted the PDF and UBL separately in each portal,
then used the discovery API without fixture document identifiers. The
installation saw no pair with one grant, without required receiver acceptance,
with a withdrawn receiving key, or after the owner withdrew the grants. Once
eligible, the accounting flow read a real ERPNext draft and its private
attachment and obtained the same draft on retry. Personal covered an accepted
delivery and Professional covered an accepted service. The run used synthetic
enrollment, signed tokens and Firestore emulation.


## Governed linked originals

The opt-in `POST /v1/linked-documents` route records an exact content
identifier against a provider connection and opaque document reference.
Only an authenticated source with the linked-document registration
capability can register the original. The service resolves the provider
connection for that tenant and organization. The route takes no URLs or
credentials. The configured HTTP adapter uses an HTTPS collection endpoint,
requires its provider credential, refuses redirects and caps response bytes
and time. Explicit loopback is for fixture tests.

The binding is immutable. An exact registration replay succeeds and a
competing reference cannot replace the binding. A disclosure records its
source at issuance, so a later linked registration cannot change an older
uploaded-copy grant. Each authorized download of a linked original retrieves
bytes from the approved provider and verifies the same content identifier.
The provider resolver receives the opaque original reference along with the
source, connection and optional section. It checks current authority before
retrieving bytes and again before delivering them. With a configured
authorization revision, withdrawal or replacement during the provider read
withholds the result. Use a fresh opaque revision on any replacement or
restoration. Existing connection-level adapters continue to check that the
connection is still enrolled on both lookups.
Changed bytes, a disconnected provider or a revoked disclosure fail closed.
The receiver learns neither the source provider credentials nor its address.

The Firestore provider admissions adapter is available to a trusted
enrollment writer. It stores the current assignment encrypted under the
tenant, organization, optional section, provider and exact document
reference. The stored value contains an opaque reader reference. ERP
credentials stay with the approved installation credential provider.
Each update checks the current revision transactionally. Withdrawal leaves
a recorded revision so a stale enrollment retry cannot restore access after
withdrawal. The actor-facing API has no enrollment write operation. In
both local portals, a new Gateway runtime and a fresh Firestore client saw
the withdrawal and refused release of the upstream PDF without contacting
ERPNext. A newer deliberate authorization restored access to the same
original. The emulator also checked concurrent enrollment and isolation
by tenant, organization, section, connection and document.

A local browser run linked the private PDF of a submitted ERPNext
Sales Invoice from each portal through a tenant and buyer scoped provider
resolver. The ERPNext source rendered and stored the PDFs. Both browsers
reloaded the index and read the exact PDF again, and a storage lookup
confirmed that the Gateway had no uploaded copy. The wrong buyer's invoice
reference and another tenant's download were denied before an ERP read.
The same buyer could retrieve the linked PDF immediately before cancellation
and received an unavailable response after the supplier cancelled the source
Sales Invoice and Delivery Note.

The supplier signed the linked PDF and UBL versions after selecting the exact
originals. Personal exercised receipt acceptance and Professional exercised
service acceptance. Each accounting installation read back one CAD 129
purchase draft and a byte-identical private PDF, even with two concurrent
import attempts. Withdrawal of the standing rule stopped discovery and
retrieval from the same connection. The UBL was generated from the supported
ERPNext projection in the lab. This result used synthetic enrollment,
Firestore emulation and a real local ERPNext source and destination. The
[ERPNext example](../examples/erpnext/README.md#supplier-source) describes
the deployment bindings required for a supplier connection.

The Firestore emulator preserved the encrypted binding across independent
clients and rejected replacement during concurrent registration. The
production gate includes connection enrollment, managed keys, egress
restrictions and protected audit evidence for the deployment.

[OWASP guidance on outbound request controls](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

### File scanning in the configured Gateway

Set `ANTIFRAUD_DOCUMENT_SCAN_SOCKET` to the absolute path of the local
ClamAV daemon socket for the scanned document profile. The Gateway sends
bytes over the socket using the ClamAV streaming protocol. It supplies no
browser filename, identity or provider credentials to the daemon. A
clean result is required before storing an upload, creating a linked
document binding or releasing a retained or provider-hosted original.
The scanned storage adapter covers general confidential files and scoped
section uploads. Linked downloads recheck the current provider assignment
after the scan. Signature and organization verification still apply.

Use a private Unix socket with access limited to the Gateway and scanner,
an updated signature database, and daemon limits that meet the supported
file and scan policy. Reject incomplete scans and configure alerts on
limits exceeded. The Gateway scans up to 8 MiB with a five-second deadline.
A rejected upload is not stored. Scanner errors, invalid replies and
timeouts withhold the file. Uploads and downloads continue only when
the active scanner returns a clean result.

For the hosted document workload, use `GET /healthz` for process
liveness and `GET /readyz` for readiness. A configured scanner must
return a clean verdict for a fixed harmless sample. A missing socket,
invalid verdict or timeout returns HTTP 503 with a generic status and
`Cache-Control: no-store`. The probe uses the same streaming command as
document inspection, without reading a tenant file. Concurrent readiness
requests share any scan already in flight. Readiness checks scanner
availability. Validate signature freshness and detection with separate
operational evidence.

In the local browser run both portals denied a marked PDF upload and
a marked provider XML, and withheld a clean linked original while the
scanner was disconnected. After reconnecting it, the clean original
could be retrieved and ERPNext could import the verified invoice. The
run used ClamAV 1.4.7 with a synthetic signature.

Hosted document runtimes require this setting at startup in Test Network
and Production. The Gateway also applies the configured scan to original
bytes supplied by invoice verification and issuance, delivery and service
acceptance, agreement signing and education evidence adapters. A non-clean
result makes the original unavailable to those flows. Check scanner uptime,
signature updates and alerting in Test Network before release. Ordinary
provider admission, byte verification and authorizations remain independent
checks. See [OWASP ASVS 5.0, file download controls](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x14-V5-File-Handling.md#v54-file-download).

Browser run `261228-utc-024129` exercised the configured scan boundary
in both portals. The same valid education evidence exported successfully
with the clean verdict and was refused as both JSON and printable PDF
with the blocked verdict. The scanner test used a synthetic daemon reply
over the private Unix socket. [ClamAV daemon protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html)

The Gateway integration test
[`document-scanner-readiness.live.mjs`](../test/document-scanner-readiness.live.mjs)
runs the configured runtime over HTTP with a real ClamAV 1.4.7 daemon
and a disposable synthetic signature database. It checks that an authorized
holder can retrieve the exact clean original in the JSON export and
download a printable PDF annex. Both exports reject a marked original
and withhold the clean original during a daemon outage. Readiness returns
HTTP 503 while liveness still returns HTTP 200. Restarting the daemon
restores readiness and both exports.

Run `261228-utc-041533` also exercised the addressed Node SDK route
with a verified supplier, a separately resolved recipient, managed
wallet sealing and a real ClamAV daemon. A clean 2 MiB file was
downloaded from the recipient's invoice index byte for byte. A synthetic
signature near the end of a 2 MiB attachment returned HTTP 422. A clean
attachment sent during a daemon outage returned HTTP 503. Neither failure
consumed the recipient's quota, stored an original or returned a delivery
receipt. Restarting ClamAV allowed the exact same message to be delivered.
The scanner run used local in-memory storage and receipt adapters. The
separate addressed invoice emulator test covers Firestore durability.

Build the Gateway and set `ANTIFRAUD_TEST_CLAMD` to the absolute path of an
executable `clamd`, then run
`node --test test/document-scanner-readiness.live.mjs`. This is local
evidence for the configured boundary and recovery. Updated operational
signatures, the deployed scanner configuration and alerting require their
own environment acceptance.

### Upload capacity

The Personal and Professional invoice upload routes accept PDFs up to 2 MiB
and XML up to 700 KiB. A protected JSON request has its own size bound.
Wallet sealing expands the stored representation, so the Firestore object adapter keeps a compact
single-record format for small sealed objects and writes larger sealed
objects in one create-only batch. The batch includes one object record
and its bounded parts. Reads require every part in order and verify the
assembled sealed bytes before passing them to the wallet. The adapter
keeps the existing object reference for exact retries and continues to
read previously stored single-record objects. Backup and retention must
cover both the object records and their parts in the same environment.
The upload request and quota limits still govern incoming files.
[Firestore storage limits](https://docs.cloud.google.com/firestore/quotas)

Browser run `261228-utc-034703` filed an exact 700 KiB invoice fixture
in Personal and Professional, enforced the configured one-file quota
and reopened the same bytes after a Gateway restart. The local
Firestore section test concurrently filed a 700 KiB original and
read back one entry. The recovery test also restored a 700 KiB
invoice PDF under the same scoped access and withdrawal decisions.

Browser run `261228-utc-035609` confirmed an exact 2 MiB invoice PDF in
both portals and rejected a PDF one byte above the limit before indexing.
Concurrent uploads respected the configured one-file quota. After a
Gateway restart, the browser downloaded the original and matched its size
and SHA-384 digest against the fixture. The same local run confirmed the
authorized ERPNext import and zero imports after withdrawal. This is local
evidence for size enforcement, exact readback and access. The earlier
live ClamAV evidence covers the separately configured scanner boundary.

The addressed invoice emulator test sent a 2 MiB PDF through the Node SDK
with an independently authorized supplier and recipient. Restarting the
Gateway preserved the exact file and delivery receipt. The same test
refused an oversized PDF, oversized XML and an oversized link envelope
before file admission or a provider fetch.

Browser run `261228-utc-040640` sent separate 2 MiB PDFs from the same
verified supplier to Personal and Professional. The two recipients
downloaded their own files from their normal invoice views and the
test compared each download byte for byte. The local filing quota
allowed the PDF and its associated UBL XML. The same run confirmed
authorized ERPNext imports on both profiles and zero imports after
withdrawal. The issuer directory and enrollments were synthetic.

Hosted Test Network and Production document sources must supply
`reserveDocumentUpload`. Use `createFirestoreDocumentUploadQuota` to apply
protected, transactional reservations. Resolve byte and file-count limits
for the authenticated tenant, organization and uploading account in the
trusted deployment. The same quota applies to uploads in the invoice
index and general confidential document route, and to uploaded originals
in governed document sections. A verified delivery service uses the destination's
configured filing account. Its quota needs capacity for each representation
the partner sends, including both PDF and UBL XML when supplied as attachments.
Linked originals stay with their provider and use a separate admission policy.

The Gateway validates the request, runs the configured scanner, and
reserves capacity before writing the original. The Firestore transaction
updates encrypted usage and records the original's reservation together.
Retries of the same exact version for the same storage placement reuse
their reservation. Concurrent new uploads share the same account counter.
A rejected reservation leaves the original and its index untouched.

The counter starts with the new profile. Existing originals and their
retention need a deployment inventory. Reservations remain allocated if a
storage write has an uncertain result, so a retry cannot exceed the limit.
Reclamation requires authoritative storage reconciliation. The Gateway
returns a capacity error without exposing the configured limit or another
account's usage.
For invoice uploads, the shared portal SDK interprets the Gateway's fixed
admission reason and corresponding HTTP status. This gives Personal and
Professional distinct messages for a storage limit, a file rejected by
the scanner and an unavailable storage or file safety check. Missing or
unrecognized reasons produce a generic response. The portal still requires
exact readback before confirming an upload.


## Mobile and outage acceptance

Use one shared Expo codebase for the Antifraud mobile experience. Start from
two explicit product configurations, Personal and Professional, with shared
navigation, white-label configuration and verification tools. Build distinct
branded distributions when partners need different customer and employee
apps. If a distribution presents more than one workspace, require an explicit
context switch and isolate the active session, local data and keys by
profile and organization. The shared data representation of legal and
individual organizations does not imply shared authority.

Keep Controller administration in its current separate online workspace for
the first release. Keep research as a separate workspace and authorization
boundary. Decisions about a future research app follow its own user journeys
and data requirements. Emergency applications can reuse neutral file import,
document-byte matching, QR assembly, trust snapshot and protected local vault
interfaces. Clinical forms, clinical authorization and emergency workflows
remain with their health adapters.

Before an outage, an authorized user can explicitly make a document available
offline. Store either an authorized protected local copy or allow the user
to supply the original digital file. Verification must work with the exact
manifest, proof set, issuer keys and an approved signed trust and status
snapshot. Keep confidential files and profile caches encrypted. A printed
QR annex is a portable proof carrier. If the digital original or manifest
is absent, the verifier reports which checks cannot be completed. An
expired or unavailable snapshot does not establish current issuer status.
Access grants and controller actions continue to require online authority.
Reconnect to refresh trust and reconcile local actions that the applicable
product policy allows to be queued.

A local invoice verifier now recovered both proof codes from an annex PDF
rasterized at 200 DPI. The verification process had network calls denied
by the operating system. The run checked both PDF and XML with a signed
synthetic status snapshot, repeated with the PDF alone, and rejected a
stale snapshot, missing originals and an incomplete QR pair. Issuer
provisioning, status refresh and protected revision persistence still
need the production trust authority. Verification uses the status as of
the signed snapshot and requires the corresponding digital originals.

The first Expo verification screen shares one implementation between
Personal and Professional. Both static web builds accepted local originals
and a signed status snapshot after browser networking was disabled. The
browser test entered both QR values decoded from the rasterized annex,
verified two originals, rejected a modified PDF, and checked that clearing
and reopening removed the selection. Each variant exported iOS and Android
JavaScript bundles. Installing the app, granting camera permission and
reading actual paper on the native devices remain separate release gates.

Prove on real iOS and Android device builds with network disabled and the
Gateway unreachable. Cold start, import a saved original, scan the printed
pairs, check independent or ordered proofs as required, and show the
trust snapshot timestamp. Exercise expired and missing snapshots, unknown
issuers, altered originals, mixed or missing QR parts, app restart, and
a profile switch that cannot expose another organization's cache. Verify
that no private document or key leaks to shared storage, notifications,
logs or platform backups. Repeat with a health proof through the same
neutral verifier and the health profile's own trust and data rules.
Assess the exact mobile builds against OWASP MASVS using MASTG evidence.
A PNG decode on the desktop is distinct evidence from this release gate.

The printable annex explains how to save the verification file before
going offline and how to scan both codes for each signature. In the local
synthetic run `261228-utc-051254`, six invoice, agreement and education
exports yielded 20 exact QR pairs across 12 layouts. The lab rasterized
A4 at 150 dpi and fitted A4 to Letter at 200 dpi. The lower-resolution
150 dpi Letter run missed a pair, so it is not used as passing evidence.
Cold-start verification consumed the decoded pairs with the network
blocked and denied stale status, changed originals and mismatched proof
pairs. Physical paper and native camera acceptance remain open.

The Gateway also accepts `paper=a4` (default) or `paper=letter` alongside
`format=proof-annex` for invoice, agreement and education proof annexes.
Each portrait page shows two upright codes side by side, centered in
the left and right halves on opposite sides of a vertical fold line.
The QR square measures 78.5 mm on both paper sizes. For a V33 symbol, this includes 149 modules and four quiet
modules per edge. In the side-by-side raster run, all 20 scanned pairs
matched their source proofs at 203 dpi and 300 dpi across A4 and US Letter.
At 150 dpi, 10 of 20 pairs decoded. Physical paper and phone-to-phone
scanning remain to be tested. This paper option applies to PDF generation only.


In run `261228-utc-061149`, Personal and Professional both used explicit
A4 and US Letter download actions for invoices, agreements and education
booklets. The browsers exercised the normal BFF and Gateway routes with
local SDK and UI package candidates. The invoice scenario used real local
ERPNext. The verifier measured the media boxes and decoded 28 exact QR
pairs from 16 PDFs rasterized at 300 dpi. It measured the same 78.5 mm
quiet-zone footprint and confirmed upright, centered codes on both paper
sizes. The run covered ordered and independent signing for agreements,
education export withdrawal and loss of the invoice accounting grant.
Release of the portal controls requires the exact SDK and UI packages in
the portal lockfiles. The browser evidence is in
`A4 and US Letter signature annex browser evidence - 261228-utc-061149.json`.

The cumulative candidate repeated the cold-start check on QR pairs
decoded directly from the new A4 and US Letter annexes downloaded by
both portals. For each paper size, fresh verifier processes accepted
two invoices, two agreements and two education booklets under their
independently provisioned trust policies. With network access denied,
they rejected expired trust, altered originals and proof pairs from
another document. Run `261228-utc-150452` used 300 dpi PDF rasters and
the exact packaged data verifier candidate. Physical print and camera
acceptance remains open.

Run `261228-utc-051741` repeated the same cases with a landscape annex and
larger codes. All 20 pairs matched the original proof text at 150 dpi
on both A4 and a layout fitted to landscape Letter. The cold-start
verifier accepted the matching files and signatures with the network
blocked and rejected stale, altered and mismatched evidence in both
layouts. This run tested digital print rasters of synthetic exports.


The [desktop offline verifier](../examples/offline/README.md#check-actual-paper-and-phone-capture)
also accepts one image per face on macOS. It reads code 1 then code 2 for
each proof and verifies the resulting set against the saved originals
and independently provisioned trust. The recorded digital check
rasterized A4 and US Letter annexes at both 203 and 300 dpi. For each
paper and resolution it verified an invoice, an ordered agreement and an
education booklet with networking denied. Missing, repeated and mixed
faces were rejected. The automated check also measures both dark symbols
and their surrounding quiet margins at the centers of the two folded faces,
independently of scan success. The text-input regression also passed. These runs
used generated image files. Physical printing and mobile camera acceptance
remain separate checks. [Face-image acceptance](../test/offline-printed-faces.live.mjs)

The [local cold-start verifier](../examples/offline/README.md) can open
saved invoice, agreement and education packages with independently
provisioned trust. The `261228-utc-032444` run started a new process per check
with network denied by the operating system. It used both browser
portals' invoice and education exports, independent and ordered
agreements, and QR text recovered from their printed PDF rasters. The
same command rejected expired trust, a modified original and proof pairs
from other exports. The laboratory fixture used the historical signed
validity window. Deployed invocations use the device clock.

[Expo application variants](https://docs.expo.dev/build-reference/variants/) ·
[Expo local database and encryption options](https://docs.expo.dev/versions/latest/sdk/sqlite/) ·
[OWASP MASVS](https://mas.owasp.org/MASVS/) ·
[OWASP mobile testing guide](https://mas.owasp.org/MASTG/)

## OWASP verification

Track individual requirements in the [document release security register](security/ASVS_DOCUMENT_RELEASE.md).
Use OWASP Application Security Verification Standard 5.0.0. Reuse the Connect
Health requirement and evidence checklist structure. Start the applicable
Level 3 review for protected document and signing workflows, including
applicable lower-level controls. Record the exact requirement IDs, deployment
and component versions, reviewer, result and repeatable evidence. A
component test, configured policy or lab QR result is partial evidence for
its control. Review applicability and every open control before stating a
conformance level.

| ASVS area | Evidence the release candidate must supply |
| --- | --- |
| V5 File Handling and V14 Data Protection | Prove input limits, file type and parser isolation, controlled storage and download, original-byte integrity and data retention. Verify external link resolver policy, failed source authentication and unavailable or changed content. |
| V6 Authentication, V7 Sessions, V8 Authorization | Verify the actual login and recovery profile, enforced actor and verified organization bindings, exact index and document authorization, metadata versus binary access, separate automated grants, tenant isolation and revocation across fresh and already connected clients. |
| V9 Self-contained Tokens and V10 OAuth/OIDC | Prove configured issuer, audience, client binding, expiry, scope and replay protections. Check secret isolation and disconnect behavior. |
| V11 Cryptography, V12 Secure Communication, V13 Configuration | Prove version and proof binding, approved signing key custody, provider trust, supported algorithm and transport configurations. Measure QR scan results separately from key and revocation assurance. |
| V16 Security Logging and Error Handling | Record the authorized actor or service, action, safe result and audit reference. Prove secrets, credentials and document contents stay out of client errors and operational logs. |

Local document token tests exercise ASVS 5.0.0 9.1.1 through 9.1.3 for
signature, algorithm and preconfigured key enforcement. They cover trusted
RS256 and ES256 tokens and a Gateway that refuses to start with missing,
malformed or ambiguous keys for its selected algorithm. The test also
checks cleanup of the source adapters when startup fails.

[OWASP ASVS 5.0.0 token requirements](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x18-V9-Self-contained-Tokens.md) ·
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html#section-4)

The local portal source issuer test rejects a signer that returns different
scopes and rejects issuance when the protected admission fails. In the
settlement integration, the issued holder token bound the verified portal
session to the same protected assignment that the Gateway checked from an
independent Firestore client. The holder recovered the invoice and payment
allocation through the registered encrypted route. Ending the session
withheld access to the still-valid bearer and prevented issuance of a new
one. This evidence covers the source token and Gateway boundaries. Hosted
login and deployment-owned session and custody still require their own
acceptance.

The managed-signer integration opens the document profile with its configured
client and public-key pin. A local fixture provides the Cloud KMS transport
contract and signs the requested digest with an ephemeral test key. The
Gateway uses the same signature and Firestore admission checks as the hosted
composition. The admitted buyer recovers the original bytes. A foreign
session requests no signature, and ending the buyer session blocks both
renewal and readback. Cloud KMS connectivity and key IAM remain deployment
checks.

The independent local Fabric regression `261230-utc-185601` matched
the Gateway's readbacks against the peer and orderer blocks with valid
transaction codes for the existing qualification and global identity
contracts.

| Local channel | Block | Committed transaction |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `be704a149840f7e7028f6dc7becf9ac8fd5638c7d67df409959dc22b1a9c9f0b` |
| `qualification-education-na` | 4 | `d7c6b574495370abc493c6481a569c89360fbf08031d9b203223b87f1ea32e61` |
| `qualification-education-na` | 5 | `12030be3d66010f25ecdcb68739b1996d5e4751bf1234e5af88aef89573bc7c0` |
| `identity-global` | 3 | `b746b3ac45fb854524e462d10b85f35ed137e18fb05379b726a205e7544991e8` |

The local disclosure evidence exercises parts of ASVS 5.0.0 controls
8.2.1, 8.2.2, 8.3.1, 8.3.2 and 8.4.1. The controls cover permission to
invoke an operation, access to a particular item, enforcement at the trusted
service, prompt withdrawal and tenant isolation. The current evidence covers
one fixture profile and does not establish conformance for the deployed
service. A follow-up with a real local ERPNext source and both browser
portals paused each download after the ERP read. Withdrawing or replacing
the exact invoice assignment withheld the PDF. A new authorized request
could read the original after reauthorization. This adds local evidence
for the timeliness of access withdrawal under 8.3.2. The originating employee and installation binding under 8.3.3
still requires configured identity and ERP enrollment evidence.

[OWASP ASVS 5.0.0 authorization requirements](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md) ·
[OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0) ·
[OWASP file handling guidance](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

## Current evidence

- The local artifact HTTP test exercises synthetic uploads and actual managed
  wallet encryption. Two organizations store the same content independently
  and retrieve their own original bytes and filenames. Persistence tests
  cover legacy-owner readback.
- The Node SDK validates the artifact identifier and SHA3-384 digest before
  returning downloaded bytes. The adapter tests include an altered response
  with the same byte count. A separately packed local SDK candidate also
  completed upload and exact readback through the real loopback Gateway
  test service. A second organization and an unrecognized bearer were
  denied. This used the existing confidential artifact route and in-memory
  network profile.
- A local proof lab reconstructed two independent detached ML-DSA-65 proofs
  from their rendered version 33-L PNG pairs and verified the same synthetic
  manifest with both keys. The same proofs were also verified from a two-page
  printable PDF rasterized at 200 DPI by a macOS process with network access
  denied. Physical paper scans, mobile acceptance, live issuer trust and
  integration with persisted Gateway proofs remain open.
- The ordered proof lab rasterized a two-page printable PDF at 200 DPI and
  reconstructed the ML-DSA-65 signature and countersignature while the
  verifier had no network access. The exact original, manifest and pinned key
  order were required. Reversed, missing and altered proofs or manifests were
  rejected by the offline lab and focused contract tests. This is synthetic
  proof evidence with locally pinned keys.
- The Firestore emulator test restarted the HTTP handler and its Firestore
  client and read the existing disclosure. A different tenant could not
  withdraw it. Concurrent withdrawal requests were idempotent, and a fresh
  handler and client denied discovery and download thereafter. The emulator
  stored encrypted disclosure claims and removed the protected installation
  entry at withdrawal. The original was uploaded through HTTP, stored under
  the existing wallet protection and reopened byte for byte by a new wallet
  instance. This test used synthetic authorities and a counterpart HTTP client.
- A real local ERPNext instance received the exact PDF from the loopback
  Gateway through a headless connector and read back the private attachment
  on a draft purchase invoice. The upload, disclosure and download used the
  actual Gateway HTTP handler and managed wallet. Repeating the import
  found the same draft. The authenticated support role was denied the ERP
  invoice and attachment. After withdrawal the same Gateway connection
  received an empty list and a 404 for the file. The Gateway identities and
  invoice accounting fields were synthetic, and the connector ran outside
  ERPNext. Normal portal intake and index discovery, actual enrollment,
  supported invoice field mapping, linked originals, Fabric anchoring and
  Test Network remain open.
- A second local ERPNext proof downloaded the exact Universal Business
  Language (UBL) XML invoice and its matching lab PDF using the candidate
  Node SDK. The connector obtained the invoice ID, dates, supplier key,
  currency, quantities, unit prices and payable amount from the XML bytes.
  The draft read back the mapped supplier, item, dates and CAD 129.00 total.
  ERP master data mapping was explicitly configured for the lab. The XML
  also carried a dispatch and a receipt reference, with standalone evidence
  records and trusted links still open. The PDF and XML were shared by two
  exact grants. Each was unavailable after withdrawal with the same
  accounting credential. A repeat found the same ERPNext draft.
- At this stage the draft adapter accepted a bounded, unadjusted CAD or USD
  invoice. It checked that exact decimal line calculations reconciled to the
  payable amount. Taxed invoices, unsupported adjustments, malformed XML
  and ambiguous fields were rejected before draft import. Complete UBL
  schema agreement, broader
  business profiles, signed binding of the XML to the PDF, issuer authority
  and normal portal intake remain release acceptance items.
- A third local ERPNext proof required a synthetic supplier's detached
  ML-DSA-65 proof over a canonical invoice document manifest. The headless
  connector recovered the manifest, UBL, PDF, despatch and receipt through
  the actual Gateway and candidate SDK. It verified the four exact
  originals, rejected an omitted fulfillment original and matched the UBL
  despatch and receipt references to the signed links before import.
  ERPNext read back the CAD 129.00 draft and its private attachment.
  Withdrawal made all five exact disclosures unavailable to the same
  connection. Supplier trust was pinned out of band for the lab. This
  run covered the supplier signature. The later recipient acceptance
  journey checks the separate signature in the ERP path.
- The next loopback ERPNext run registered the UBL original through a
  protected HTTP test provider. It rejected changed upstream bytes, then
  verified the restored original with the supplier proof and fulfillment
  set and read back the accounting draft and its private PDF. After
  withdrawal all five disclosures were denied, with no additional call
  to the provider. The provider and Gateway identity bindings were
  synthetic. The portal intake, live provider enrollment and Test Network
  gates remain open.
- A follow-up run used the configured document runtime with individually
  signed source and ERP access tokens from the local test issuer. Real
  ERPNext read back the same verified signed and linked invoice flow.
  Suspending the registered accounting assignment denied the still-signed
  token before the provider was contacted. The authorized source then
  revoked its disclosures, which were inaccessible again after the
  accounting assignment was restored.
- Chrome exercised the Documents panels of both actual Next portals and
  their intake routes with the released Node SDKs and a configured local
  document Gateway. Each portal uploaded a distinct private PDF, waited
  for authorized byte-for-byte readback before displaying the receipt,
  and rejected the other portal's test session. The other organization
  could not retrieve the original directly from the Gateway. Accounts,
  tokens and the persistence profile were synthetic. This result covers
  the browser upload journey. A live login, an authoritative index
  entry and list, linked registration from the browser, the live
  network gates and signer acceptance are separate checks.
- In the follow-up Chrome journey each portal indexed the uploaded PDF
  under the Schema.org invoice classification. After a page reload it
  listed the same original and downloaded byte-for-byte matching content
  through the invoice index BFF. A different organization and the other
  portal's session were denied. The Gateway used the Firestore emulator
  for the protected index and encrypted originals. The emulator also
  verified that the scoped index survives a new client, that concurrent
  registration is idempotent, and that paginated discovery loses no
  entries. Production enrollment, a live network and the additional
  sector and investor classifications remain open.

- The browser linked-invoice acceptance selected an enrolled provider in
  Personal and Professional and submitted an opaque invoice reference.
  The Gateway contacted an authenticated local provider, captured the
  exact original and recorded the private linked entry. Each portal
  rediscovered the entry after reload and downloaded the same PDF. A
  different organization was denied before the provider was called, and
  a changed source version was denied by the original's content identifier.
  The test used synthetic provider connections and Firestore emulation
  for the link bindings and index. Live provider connections, production
  identity enrollment and the broader release gates remain open.
- From each browser portal the source opened an indexed invoice and
  granted its exact PDF and provider-hosted UBL versions to an enrolled
  accounting connection. The connector used its distinct access token
  and read both originals, and a real ERPNext sandbox returned a CAD
  129.00 draft and private PDF. The source withdrew the two permissions
  from the browser. The same ERP connection then discovered neither
  grant and could download neither file. The test used synthetic source
  and accounting identities, an authenticated provider fixture,
  Firestore emulation and a real local ERPNext instance. Deployment
  enrollment and Test Network remain separate release gates.
- Personal and Professional each exercised a separate standing invoice rule
  in an isolated local browser run. The source authorized the issuer of an
  already verified invoice for the enrolled accounting installation. The
  reference invoice stayed private. The same installation discovered only
  the new PDF and provider-hosted UBL after supplier issuance and independent
  receipt or service acceptance. ERPNext read back a CAD 129.00 purchase
  draft and its private PDF for each buyer. Repeated import kept the same
  draft. Revoking the standing rule removed discovery, proof status and file
  access for both originals from that same connection. The run used
  synthetic identities and ended at draft accounting. The rule reused
  the indexed original, document disclosure and issuer-proof contracts.


### HL7 FHIR attachment compatibility

This is the Antifraud interoperability contract for messages that deliver a
document, update an index, or request work on an existing document. The
Antifraud index and the health index keep their own records and access rules.

| Layer | Antifraud profile | SOS clinical attachment profile |
| --- | --- | --- |
| Collection | The encrypted DIDComm message carries a JSON:API primary document. `body.data[]` is an ordered array of Communications. | The outer FHIR batch Bundle carries the Communications in `entry[].resource`. |
| Document binding | `relationships.attachments.data[]` on each Communication references its own entries in the DIDComm message's top-level `attachments[]`. A Schema.org `DigitalDocument` and `MediaObject` describe the exact indexed original. | Each `Communication.payload.contentAttachment` contains an `application/fhir+json` inner Bundle. Files belong to `DocumentReference.content[].attachment` inside that Bundle. |
| Example | An iCalendar appointment is a `text/calendar` attachment. This can be delivered with a message without filing it in the index. | The inner Bundle contains the `Appointment` and its associated `DocumentReference`. The calendar file in the `DocumentReference` remains `text/calendar`. |

On the Antifraud side each attachment ID resolves once in its own message.
Binary data is inline when permitted or carried by a protected locator with a
multihash. In the shared Communication batch profile, an optional
`relationships.operationDocument.data` reference points to a separate
JSON:API attachment carrying the inner operations. An inner
`meta.request.method` of `GET` describes a logical read. It does not create a
Gateway GET route. The operation attachment and the file attachment have
different roles. [DIDComm Messaging 2.1](https://identity.foundation/didcomm-messaging/spec/v2.1/)

Use the same Antifraud attachment placement for ordinary document messages
and for Communications that request index updates. Each message's primary
`data[]` holds the Communication collection. Its separate operation document
describes the requested index actions. A calendar invitation or other file
can be delivered with no index operation at all. Select the wire profile at
the trusted interoperability boundary and apply the relevant delivery or
filing policy there.

The proposed cross-space transformer belongs in a shared server-side
interoperability adapter used by the BFFs or integrations. Apply it only to
supported profiles and only after authorizing the exact message, requested
operation and original version. Read the original using its current
permission, check its digest and preserve the bytes, media type, issuer,
version reference and provenance as the attachment container changes. Never
regenerate the original calendar file or assume the authority to file it
because it was delivered. If a derived document is needed, link it to the
original and give it separate evidence. A source signature on the PDF or UBL
does not cover a derived FHIR Invoice.

The local FHIR utility contract already checks the appointment and calendar
Bundle, including rejection of `text/calendar` as a direct Communication
payload. The bidirectional cross-space ICS workflow still needs implementation
and composed acceptance through encrypted Antifraud Communications and the
shared BFF. Verify exact byte readback in both directions, multiple
Communications with independent attachment bindings, separate delivery and
filing permissions, cross-organization denial and withdrawal of read access.

### Verified invoice originals for healthcare presentation

A browser may use GET to download a file or projection from its BFF. The BFF
verifies the portal session and subject authorization before serving either
representation. The release contract for BFF and authorized ERP access to
private Gateway index operations is encrypted DIDComm over HTTPS POST, with
the ordered Communication and attachment bindings described above. The
Gateway creates its own jobs after authenticating and validating the
Communications. Submission acknowledgment and correlated result retrieval
are separate exchanges.

**Registered path.** The configured Antifraud Gateway serves invoice
verification and original downloads through
`POST /v1/didcomm/communications` and
`POST /v1/didcomm/communications/_result`. The shared CH handler uses the
registered path when configured. CH Personal and Professional recovered the
exact PDF through that path in the local composition. They also served
separate, unsigned R4 and R5 Invoice projections linked to the original.

The registered Antifraud Personal and Professional BFFs use a deployment-owned
session custody resolver. After verification they offer version-pinned
downloads of the selected PDF or UBL and the linked checkout receipt when
present. The browser receives only the safe proof summary or exact bytes.
Both real Next.js apps exercised this path in Chromium against the local
configured Gateway, using synthetic portal sessions and stored originals.
A foreign tenant and a withdrawn browser session could not reuse the
receipt URL. The Gateway trace used encrypted POST for proof and download.
That browser run used the compatibility request to list the index.

The 30 December 2026 local Chromium run used the published Antifraud Node
SDK 0.13.0 and the portal source issuer for the buyer in each app. The
test issued a separate token for each synthetic browser session, persisted
its assignment, and read the admission through the Gateway's independent
Firestore client. Both portals recovered the exact signed PDF, UBL and
payment receipt. The same run covered manual upload, a governed external
link, grant withdrawal, both annex paper sizes and the matching offline
package. A different tenant could not reuse the buyer's download.
After each session was closed, the unchanged bearer was rejected at the
Gateway even when presented directly by the test SDK through registered
encrypted POST. The clinical handler also returned the original PDF and
unsigned FHIR R4 and R5 views in the same run using SOS Node candidate
`a298a1f`. This composition uses synthetic browser sessions and local
signing. A hosted sign-in and the deployed custody profile still require
their own acceptance.

The registered invoice paging profile is enabled with
`invoiceCommunications.indexReads: true`. The SDK submits and retrieves an
encrypted Communication using the two POST endpoints above. The DIDComm
operation document contains a single JSON:API resource of type `InvoiceIndex`
with ID `invoices`, operation `list-indexed-invoices`, logical method `GET`,
and an optional opaque cursor. Ordinary document attachments are rejected.
The Gateway binds the page to the enrolled source, rechecks its current
authority on each POST, and only releases a stored reply when its page still
matches. The direct Gateway list GET returns 404 with this profile enabled.
A deployment must update its portal BFFs to use the registered SDK and session
custody before enabling this setting.

The local Chromium composition used the packed Antifraud Node SDK candidate
from `f468431` and both actual Antifraud portals. Each portal listed the owner's
exact signed PDF and UBL entries, verified their proof, and downloaded the
unchanged originals and payment receipt. A foreign session saw no matching
entry and received 404 for the copied receipt URL. Withdrawing the owner's
portal session denied the saved invoice list and receipt. The Gateway trace
contained only the registered submission and reply POST endpoints during each
browser run. The same test separately recovered the signed PDF and unsigned
FHIR R4/R5 projections through the CH Personal server handler. The invoice
records in this composition came from the local Firestore emulator.

On the registered invoice profile, direct Gateway GET requests for an
indexed invoice's verification or file return the same 404 for known and
unknown artifact identifiers. An authenticated buyer uses the enrolled
encrypted exchange to recover the exact signed original. The portal BFF
can still present a normal download link at its own origin.

The generic confidential-artifact download also withholds indexed invoice
files and addressed Sandbox checkout receipts when registered invoice
Communications are configured. Ordinary authorized artifact downloads
and ordinary file grants remain available. A checkout receipt cannot be
released through a generic file grant. Obtain it through the enrolled
invoice exchange, bound to the signed invoice pair.

For a manual invoice upload the Gateway rereads the exact bytes from
the filing tenant's storage, checks the media type and original bytes,
and rechecks filing authorization before publishing the index entry.
The upload POST returns `originalReadback` with the verified content
identifier and byte count. The portal SDK validates those fields and
uses the upload response for confirmation. An unreadable or different
original leaves no new index entry and yields no success response.

The local browser run exercised the real Documents forms in Personal
`1976307` and Professional `f9f9738` with an immutable SDK candidate
from `3848c0b`. Both used the effective Next.js and React versions from
their lockfiles. Personal filed a synthetic PDF and Professional filed
synthetic invoice XML. Each browser got its confirmation after a single
Gateway POST. The scoped, encrypted artifact store in the Firestore
emulator reread the exact original, and the persisted index remained
visible after reloading the portal. The Professional index excluded the
Personal upload even though the synthetic organization reference was the
same in both tenants. Each withdrawn portal session lost index access.
After each filing, a direct generic Gateway GET for that invoice returned
404 for the same authenticated holder.

This run proves the manual upload and confirmation through the actual
browser, BFF, SDK and Gateway. The manual upload uses HTTPS POST with its
inline attachment structure. That browser run used the
compatibility Gateway GET for the saved invoice list. Neither path was exercised here over the
registered encrypted Communication exchange. The separately tested
registered download serves signed originals after verification.


**Registered manual upload.** The Gateway supports manual invoice filing
through the registered Communication pair when
`invoiceCommunications.invoiceUploads: true` and tenant-scoped original
storage are configured. The source token needs `document:register` and the
enrollment must still authorize `confidential-artifact:write`. The operation
document contains one `InvoiceIndex` resource with ID `invoices` and logical
method `POST` for operation `upload-indexed-invoice`. Its metadata carries the
Schema.org document and file name. The original travels in the separate DIDComm
attachment referenced by the same Communication.

The Gateway enforces the document and attachment digests, limits the PDF to
2 MiB and the XML to 700 KiB, and applies configured scanning and quota
admission before writing. The encrypted reply carries the scoped index entry
and exact original identifier and byte count. An exact retry reuses admission.
Before releasing the reply, the Gateway rechecks the enrollment, the index
entry and the exact original bytes. The direct invoice upload endpoint returns
404 when this profile is enabled. Coordinate activation with an enrolled
manual upload client.

The local browser composition tested SDK candidate `00f9a0d`, Personal
`b38e6f0` and Professional `d3dbe2c`. Each portal saved a new PDF and an XML
through its ordinary invoice form. Both refreshed their own index and showed
the exact identifiers returned in the correlated upload receipts. The test
compared all four originals to the tenant-scoped storage bytes and denied
foreign index visibility. Each portal's Gateway traffic was confined to the
two encrypted POSTs used for submissions and results. The same run verified the
2 MiB PDF limit through the configured Gateway and independently recovered the
previously signed invoice, UBL and payment receipt.

**Registered download of an indexed original.** The registered paging profile
also serves the index holder's exact original over the same encrypted POST
pair. Use a single `InvoiceIndex` operation of
`read-indexed-invoice-original` with logical method `GET`, the indexed content
identifier and a 32 KiB aligned offset. The Gateway checks the live reader
assignment and index scope, reopens the exact bytes, and returns the
correlated binary chunk as a DIDComm attachment. The SDK assembles all chunks
and checks the full content identifier before delivering any bytes to the
portal. The download verifies the exact indexed bytes. Issuer proofs,
version-pinned verified originals and delegated grants use dedicated operations.

The browser composition used Node SDK candidate `e17ff15`, Personal
`bf183f2` and Professional `56f3c14`. Each portal filed a fresh PDF and XML,
then downloaded the exact bytes using the links in its saved invoice list.
A foreign session received 404 when it opened either copied link. A withdrawn
session received 401 from the portal before it reached the Gateway. The
browser-to-portal download stayed at the portal origin. The Gateway trace
contained only registered POSTs. The transport test also checked an exact
chunk from a 2 MiB invoice and denied a writer-only token and a foreign or
withdrawn reader. SDK tests rejected a changed final fragment and a
withdrawn read without delivering partial bytes.

**Registered provider links.** Enable `invoiceCommunications.invoiceLinks: true`
for provider references admitted by the trusted connection directory. The
holder's registered token needs `document:register` and the current
assignment needs `linked-document:register`. The SDK first asks the Gateway
to inspect the original with `preview-indexed-invoice-link` and then files
that content identifier with `register-indexed-invoice-link`. Both operations
use an `InvoiceIndex` resource with ID `invoices` inside a registered
Communication. The Gateway obtains the bytes through its configured provider
connection and checks the same identifier before binding. For a registered
link, the Gateway reopens the provider original to confirm the saved reply
and on later download. The index retains the binding and version. The
provider retains the file. If the original changes or the connection is
withdrawn, the exact version becomes unavailable through that link.

The local Chromium composition used Node SDK candidate `e2cd5fd`, Personal
`2df5958` and Professional `adef0f1`. Both portals filed a fresh reference
from the test provider using their normal form, displayed the linked invoice,
and downloaded its exact bytes. The protected original store had no copy of
the linked file. The Gateway trace used registered encrypted POSTs. A
separate test replaced the provider bytes between preview and registration,
confirmed that the stale version was absent from the index and link store, and
denied a foreign tenant or withdrawn provider access to the saved reply.

**Registered invoice disclosure management.** A configured Gateway can
enable `invoiceCommunications.invoiceGrants: true` for exact invoice grants.
The current owner assignment needs the index read and disclosure management
capabilities. Submit a single `InvoiceIndex` operation identified by the
exact content ID. Use `create-indexed-invoice-grant` with logical `POST`
and a verified recipient reference and expiry, `list-indexed-invoice-grants`
with logical `GET` and an optional cursor, or
`revoke-indexed-invoice-grant` with logical `DELETE` and the grant ID.
The encrypted submission and retrieval remain POST. The profile denies
the corresponding direct Gateway routes.

An admitted creation derives a stable grant ID from the authenticated job
scope and signed message ID. Retrying after a lost confirmation or lease
recovery keeps the same stored grant. The Gateway returns the creation
receipt only while the exact recipient and grant remain current. It returns
the revocation receipt only after confirming that the exact grant is
withdrawn. After withdrawal the recipient cannot recover a previously sealed
reply, and replaying creation cannot restore the grant.

The local browser run exercised the same controls in Personal and
Professional. Each portal granted access to one enrolled ERP installation,
listed the exact invoice consent, and withdrew it. The installation could
read the exact original before withdrawal and received a private 404 after
withdrawal. The Gateway trace contained only the registered encrypted POST
exchange. A real ERPNext worker also read back the existing 2.50 CAD Stripe
Sandbox invoice with its PDF, UBL and separate receipt. Repeating the import
returned the same draft. The grant and withdrawal checks provide partial
local ASVS 5.0.0 V8 authorization evidence. Signed, encrypted envelopes
exercise V11 cryptography at the message boundary. The HTTPS-only Gateway
trace supplies partial V12 secure communication evidence for that
connection. [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0).

The combined paid-invoice run on December 30 UTC used packed Antifraud
Node `0.12.0` candidate `2f0ebed` and the existing Stripe Sandbox collection.
It ran both Antifraud browsers, the real ERPNext worker, and the committed
Connect Health Personal `422a51b` and Professional `f54f0974` invoice
handlers against one local HTTPS Gateway. The two health handler fixtures
projected the same CAD 2.50 gross amount in R4 and R5, linked to the exact
PDF and without an issuer signature on the projections. Withdrawal removed
the clinic's delegated invoice view, and the separate holder still
retrieved the original. This checks shared document and projection behavior
with a paid licence fixture. The clinical workflow is covered separately
by the synthetic emergency composition.

**Legacy compatibility path.** On a Gateway configured for registered
invoice Communications, direct GET on
`/v1/document-index/invoices/{artifactId}/verification` returns the same
private 404 for a known or unknown artifact. This also applies to
`?originals=1`. Registered consumers use the encrypted POST exchange even
when the browser requests its own BFF download with GET.

The HTTPS and Firestore acceptance test uses the same enrolled buyer to check
both rejected direct GET requests and successful encrypted verification after
a Gateway restart. With the published SDK pins, the local run also exercised
the two Antifraud browser downloads, the CH Personal and Professional PDF and
FHIR handlers, and ERPNext import of a synthetic CAD 2.50 licence invoice.
ERPNext read back one draft with the three private originals and returned
the same draft on retry. Withdrawing the UBL grant stopped new receipt
retrieval and import through the same registered accounting installation.

The direct indexed verification endpoint remains available to compatibility
profiles without registered invoice Communications. On gateways with registered
delegated custody, proof and original retrieval for disclosed invoices also use
the encrypted exchange. Direct index listing, source-side download and
disclosure management continue to have separate compatibility paths. Virtual BFF tests can
mount the shared handlers with injected sessions and transport alongside the
real portal-to-Gateway acceptance.

The invoice proof manager can execute the invoice work selected by the
dispatcher from an authenticated and admitted Communication batch. The
`DigitalDocument` operation uses `meta.request` with method `GET` and
operation `verify-invoice`. Omit `meta.manifestVersion` to discover the
current verified version for the exact indexed original. If supplied, it
must match the signed version. Chunk reads always require the exact version.
The manager checks every operation before beginning reads,
then uses the existing proof, trust and exact-original checks. Results
retain Communication order and the request and thread identifiers. A changed
assignment or unavailable selected version withholds the batch result.

The local package composition exercised two ordered invoice reads with an
actual compact ML-KEM and ML-DSA envelope, an independently signed invoice
manifest and an in-memory document index. Pack Antifraud Data Utils at
`c2a3efd` into an isolated consumer directory and point
`ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE` at that directory. Build the
Gateway and run `node --test test/invoice-proof-verification.test.mjs`.

The [Firestore Communication job test](../test/firestore-invoice-communication-jobs.emulator.mjs)
exercises the persistence adapter for invoice verification jobs. Within an
authenticated tenant, organization, actor, assignment and client, an exact
retry with the same encrypted bytes and message expiry reuses its admission.
Different bytes for the same signed message ID conflict. Server-managed
leases allow work recovery after interruption. A worker with an expired
lease cannot commit or overwrite a reply. The completed row retains the
request digest and encrypted reply through the signed expiry and releases the
request ciphertext. The worker can retry an interrupted read after its lease
expires. It can commit only one result. These checks cover bounded request and
result messages for invoice verification.

#### Encrypted HTTP exchange for invoice verification

The HTTP handler enables this profile when an explicit registered-client
authority, custody adapter, invoice verification manager and Firestore job
store are supplied. The current profile handles exact invoice verification
work. `POST /v1/didcomm/communications` accepts a JSON object with a single
`request` containing the signed then encrypted compact message. The
Gateway verifies the current enrollment and returns an empty HTTP 202 for
an admitted submission. The request drives the bounded invoice work and
one recoverable encrypted reply. Retrying the exact submission can resume
work if the prior worker's lease expired.

For protected retrieval, post the exact same envelope as `request` to
`/v1/didcomm/communications/_result`. The separate response contains an
encrypted `response` and uses `Cache-Control: no-store`. The enrollment
version and exact request bind the durable reply. Before delivering it,
the Gateway rechecks the current buyer, invoice and any associated
checkout receipt. It withholds a stored reply if the currently permitted
result has changed. The reply's transport signature identifies the
Gateway. The original invoice signature still identifies its issuer.

The [loopback HTTPS and Firestore test](../test/firestore-invoice-communication-http.emulator.mjs)
uses the published Antifraud Data Utils `0.9.0` contracts, separate
Gateway and invoice signing keys, and a synthetic registered source client. It verifies one encrypted reply across concurrent submissions and
readback through a restarted Gateway handler. It covers different
ciphertext with the same ID, tenant and enrollment changes, assignment
withdrawal before delivery and during signing, and withdrawal of a linked
checkout receipt. Set `ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE` to the isolated
candidate consumer and run the test with a loopback Firestore emulator.

The earlier local run used published Antifraud Node SDK `0.7.0` to
verify the exact invoice over encrypted POST. That SDK still downloaded
the original from the separate private file route.

The encrypted original candidate uses the same two POST endpoints for
verification and byte retrieval. Send one logical `GET` operation named
`read-invoice-chunk` in the authenticated Communication. Its
`DigitalDocument` identifies the selected signed invoice original and its
metadata contains the exact `manifestVersion`, a byte `offset`, and a
`representation` of `invoice-pdf`, `invoice-ubl`, or `checkout-receipt`.
Offsets start at zero and advance in 32 KiB increments. The receipt is
resolved from the verified signed pair. A receipt read has offset zero.
Each successful encrypted reply carries one JSON:API Communication
referencing one top-level DIDComm binary attachment. The Communication
metadata identifies the returned artifact, representation, offset and
whole-file byte count.

The Gateway rechecks the current assignment, the signed version and the
verified bytes when producing each reply and before making a committed
reply available. The SDK validates message correlation and the attachment
binding, checks length and ordering, and verifies the full content
identifier before releasing the assembled file. An incomplete or
withdrawn read provides no file to the portal. Registered downloads use
the names `invoice.pdf`, `invoice.xml` and `checkout-receipt.json`.

The local composition uses the new packed Antifraud Node SDK candidate
at `ANTIFRAUD_TEST_NODE_SDK_CANDIDATE`. It reads a two-part PDF, its UBL
and the linked receipt through the configured Gateway entirely by
encrypted POST. It withdraws buyer access after the first PDF fragment and
checks that the browser-facing handler releases neither part of the PDF.

The configured document Gateway enables the encrypted verification endpoints
when its trusted `ANTIFRAUD_DOCUMENT_SOURCE_MODULE` supplies
`invoiceCommunications`. This option requires the protected invoice index,
issuer proof verification, a Firestore client and server-owned collection
prefix, and a registered custody resolver. The Gateway verifies the source
access token, intersects its scope with the current assignment, and sends
only the verified token binding and actor to the custody resolver. The
resolver returns the enrollment version and operations for opening the
request and sealing the reply. Revoking the token or assignment withholds
access. Changing the enrollment version invalidates the stored reply. Accounting installations with
disclosure tokens retain their own authorization path.

A host enables the delegated profile by supplying
`invoiceCommunications.resolveDisclosureEnrollment(binding, recipient)` in
the same deployment-owned source. The Gateway obtains the binding from the
verified recipient or workload token and resolves its current assignment,
role or service, installation, and approved source. The registered
custody adapter cannot replace those values. The Gateway binds the
recipient identity to the durable reply. Ordinary index credentials
continue to use the independent source enrollment resolver.

With the delegated profile, send `discover-disclosed-invoices` for the
current installation page and `verify-disclosed-invoice` for the exact
artifact and grant. `read-disclosed-invoice-chunk` adds the signed manifest
version, representation and aligned offset. A checkout receipt requires
both the PDF and UBL grants and their shared signed version. The Gateway
checks the original under the existing disclosure manager, then rechecks
the recipient, grant and issuer proof. The SDK verifies the returned
attachment bindings and complete original digest before returning bytes.

The delegated composition runs the actual CH Professional API handler
with a registered clinic session and a separately enrolled accounting
workload. Both use private grants stored in Firestore. The professional
handler returns the exact PDF and unsigned FHIR R4/R5 projections under
its grant and denies both after withdrawal. The accounting worker
discovers and verifies the invoice, reads the exact PDF, UBL and checkout
receipt solely over encrypted POST, and writes an unpaid draft in the
local ERPNext sandbox. It reads all three private files back byte for
byte. An exact retry returns the same draft. A different installation
sees no grants and cannot fetch the original. Withdrawing the UBL grant
withholds the receipt and prevents the accounting worker from confirming
another import. This evidence uses synthetic parties and an invoice
fixture. The ERPNext installation is real.

The local Vault repeat on 30 December 2026 used the SOS PostgreSQL Vault for
both invoice originals, the checkout receipt, the protected index, the
issuer proof and the accounting grants. The worker used the published
Antifraud Node SDK 0.14.0 and the real loopback ERPNext installation. It
reopened a 2.50 CAD draft and compared the PDF, UBL and receipt with the
original bytes. An exact retry returned the same draft. Another installation
could not discover or read the originals. Revoking the UBL grant blocked
checkout-receipt recovery and prevented a further import. An independent
Vault client confirmed the persisted revocation, while the PDF grant
remained active. The invoice and checkout evidence were synthetic.

Repeat this case with `ANTIFRAUD_TEST_VAULT_ERPNEXT=true`,
`ANTIFRAUD_TEST_REAL_ERPNEXT=true` and
`ANTIFRAUD_TEST_REGISTERED_INVOICE_GRANTS=true` in the HTTPS composition.
Use the isolated PostgreSQL Vault fixture and loopback Firestore emulator
described in the [architecture guide](ARCHITECTURE.md). Set
`ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE` and
`ANTIFRAUD_TEST_NODE_SDK_CANDIDATE` to the installed exact dependencies.
The ERPNext test uses the dedicated local fixture account.

The connector CLI now requires registered Communications custody before
contacting either the Gateway or ERPNext. An explicit invoice version
selects the exact source and proof returned by discovery. If a subsequent
read returns a different source or version, the connector stops before
writing the corresponding draft or attachment.
[Connector checks](../test/erpnext-accounting-worker.test.mjs)

Add `ANTIFRAUD_TEST_CH_PROFESSIONAL_ROOT` for the professional handler
case and `ANTIFRAUD_TEST_REAL_ERPNEXT=true` for the local accounting
installation case when running the HTTPS composition. The latter uses the
existing loopback-only ERPNext sandbox and its dedicated fixture account.
When the composition includes the CH Personal handler, point
`ANTIFRAUD_TEST_NODE_SDK_CANDIDATE` to an isolated install containing the
approved Antifraud and SOS Node SDKs and FHIR Data Utils 0.8.8. CH Personal
loads its invoice adapter alongside the authority module. The handler test
loads the FHIR claims contract from the same install.
Neither case uses Test Network payer, commercial provider or ledger
credentials.

The local configured runtime proof uses actual signed OAuth tokens and a
synthetic registered custody adapter over HTTPS and a loopback Firestore
emulator. It exercises the ordinary document runtime with current exact
proofs, retries across Gateway restart, a substituted ciphertext, a foreign
tenant and revocation. The hosted source must still be configured with
its actual enrollment and custody adapters.

The CH Personal composition also opens its normal invoice API handler with a
synthetic current portal session and the packed SOS Node SDK at `00a330d`.
The handler obtains the registered transport binding from the configured
authority for the exact invoice version. It recovers the signed PDF byte for
byte and projects the same invoice as unsigned FHIR R4 and R5 collections
with the mapped clinical issuer and a link to the original. Withdrawing the
buyer assignment denies both portal representations before the file read.
The Gateway trace uses encrypted POST throughout the registered verification
and original download. The clinical handler run uses serial exact replays. The separate Firestore job-store test exercises two
concurrent clients.

To repeat the clinical handler run, also install the SOS Node SDK candidate
and published FHIR Data Utils `0.8.8` in the isolated consumer. Set
`ANTIFRAUD_TEST_CH_PERSONAL_ROOT` to the absolute CH Personal source checkout.
Generate a short-lived test certificate with IP subject alternative name
`127.0.0.1`. Pass the test key as `ANTIFRAUD_TEST_CH_TLS_KEY` and the
certificate as `NODE_EXTRA_CA_CERTS` when starting Node. The application
handler uses the ordinary HTTPS client and validates that certificate.

Hosted enrollment, portal configuration and retirement of the direct
Gateway verification GET remain pending. The
clinical run covers the CH Personal server handler. The rendered browser and
the CH Professional encrypted disclosure path require separate acceptance.

The local healthcare composition exercises the actual Personal and
Professional invoice handlers with independent portal sessions, the packed
SDKs, the real document Gateway and the Firestore emulator. Both handlers
recover the exact signed PDF and the confirmed reimbursement for the same
version. The Professional Claim submission worker reads the encounter from
a synthetic HTTPS EHR using a credential scoped separately from the payer.
An open encounter produces no submission or receipt. Once the same
encounter is finalized, the worker submits exactly one Claim and reuses
the stored receipt, which contains the Claim reference and version. The
adjudication read uses that reference to check the versioned ClaimResponse.
The reimbursement case also drops the payer's first response after the payer
has accepted the Claim. The Professional worker leaves its local receipt
empty on that attempt. Its conditional retry returns the same Claim and
records that Claim's identifier and version. A further retry uses the saved
receipt without sending the Claim to the payer again.
The Professional billing worker reads the issued FHIR collection from a
synthetic HTTPS EHR. It delivers the PDF and UBL to the holder's index and
registers the clinic's detached organization proof. The clinic reviews and
registers that proof through its own enrolled encrypted Gateway POST. The
holder uses independent registered custody to read the protected originals.
Withdrawing either enrollment prevents confirmation. Exact retries preserve
the two delivery receipts and proof. An invoice collection for a different
patient with the same billing recipient files nothing. The emergency invoice
worker also rejects a charge for another encounter of the same patient.
The submitted Claim and the issued invoice reference the same encounter.
The registered clinical issuer repeat uses the packed Antifraud Node SDK
candidate from `57a1a95`. The public `0.13.0` package lacks registered
issuance. Use the published version that carries this contract before promoting
the worker to Test Network.
The payer issues a separate versioned response. The billing authority uses
it to resolve responsibility amounts for that exact signed invoice.
R4 and R5 collections use the authority's mapped clinical issuer
and link the original without carrying an issuer signature on the projected
data. The holder retains access to the original during payer outage. Removing
the professional disclosure withholds the original and projection while a
separate finance permission can still read the balance. Closing either
portal session withholds its corresponding reads.

On 2 January 2027 UTC the local Chromium composition opened **Clinic
invoices** in CH Personal before opening the invoice. The configured
Gateway checked the holder's registered custody for the page and every PDF.
The browser showed the authorized signed version, omitted the unsigned
draft and withheld the list from another session and after holder
withdrawal. It then reopened the exact original and reimbursement from the
same emergency handoff. The trace contained only encrypted Communication
POSTs from the BFF to the Gateway. This adds local evidence for the
authorization checks in the document release security register.

To repeat the composition, set `NODE_ENV=test` and `FIRESTORE_EMULATOR_HOST`
for an isolated loopback emulator. Set `ANTIFRAUD_TEST_HEALTH_PORTAL_PACKAGES`
to the absolute fixture directory with exact installed health Node,
Antifraud Node and FHIR Data Utils candidates. Set
`ANTIFRAUD_TEST_PERSONAL_PORTAL_ROOT` and
`ANTIFRAUD_TEST_PROFESSIONAL_PORTAL_ROOT` to their source checkouts. Run
`node --test test/firestore-invoice-settlement.emulator.mjs` after building
the Gateway. For the browser composition, first run the registered emergency
support Playwright profile with the synthetic payer in Connect Health
Professional. Set `ANTIFRAUD_TEST_EMERGENCY_BILLING_SCOPE` to the resulting
`emergency-billing-scope.json` test attachment. The file contains the clinic
and exact patient and service request read back from the committed Task after
starting care. The synthetic clinical fixture assigns a distinct Encounter
reference and includes it in the browser handoff. Claim submission and the
issued invoice use that exact encounter. The local test read back the same
reference from the submitted Claim and recovered the signed original and the
unsigned FHIR R4 and R5 projections through both portal handlers.

On 31 December 2026 UTC, a new paired Chromium journey started care while the
payer still held the eligibility query, then read the committed Task from SOS
Gateway `e677360a`. It produced a fresh billing handoff for the same patient,
clinic, service request and Encounter. The follow-on PostgreSQL Vault test used
that handoff and the exact completed Encounter to submit the Claim. It checked
deductible, coinsurance and out-of-pocket maximum, direct insurer payment,
reimbursement and unavailable-payer scenarios. In both real CH portal pages,
Chromium downloaded the clinic's exact signed PDF and linked unsigned FHIR R4
and R5 views. Payer unavailability left the original available. Revoking the
professional disclosure withheld subsequent document requests and withdrawing
the session blocked the corresponding reads. The portal document requests sent
only encrypted POST to the registered Gateway.

The browser start used SOS Node candidate `0.12.0` from `a298a1f`. The
settlement test used the published SOS Node `0.11.2`, Antifraud Node
`0.14.0` and FHIR Data Utils `0.8.8` with Personal `a65a02c` and
Professional `9a127bb3`. Four tests passed without skips. The payer, EHR,
clinical enrollment and payment receipts were synthetic. This is local
acceptance before the Local Network and OVH Test Network journeys.

A later run on 30 December 2026 reused the exact browser attachment
from the pending-payer acceptance in CH Professional `84338807`.
The payer still held the eligibility request when the start-care operation
returned. The browser released the simulated outage and then read the
persisted Task back. The downstream clinical fixture used the same patient,
clinic, service request and Encounter. It refused billing before that
Encounter was finished. The actual billing worker and synthetic payer
committed the Claim and adjudication for that Encounter, and both health
portals reopened the clinic's signed original and the corresponding
settlement. The registered Gateway exercised direct payment, reimbursement,
deductible, coinsurance and maximum out-of-pocket cases. Both portals
delivered separate unsigned FHIR R4 and R5 views linked to the original.
The composed run passed four tests using Antifraud Node candidate
`f0890f2` and SOS Node candidate `a298a1f` with FHIR Data Utils `0.8.8`.
The payer and clinical system were synthetic. Partner and Test Network
acceptance remain open.

On 1 January 2027, CH Professional `a00f14be` and CH Personal
`431f114` ran the registered emergency browser journey with the published
SOS Node SDK `0.12.0` and SOS Gateway `4b3e0fff`. Care started while the
eligibility request was still pending and the Gateway returned the persisted
task during the simulated payer outage. The PostgreSQL Vault settlement run
consumed the fresh browser handoff, passed four tests without skips and
exercised direct payment, reimbursement and authorized review in both
portals. It verified the exact signed PDF and the separately linked unsigned
FHIR R4 and R5 projections. The payer and clinical fixtures were synthetic.

On 2 January 2027 UTC the settlement composition used the exact Task and
Encounter handoff from the paired browser that submitted the reviewed
prior authorization. The enrolled synthetic EHR checked completion before
billing. The worker and payer exercised direct payment, reimbursement,
deductible, coinsurance and maximum out-of-pocket scenarios. The public
registry verification used Antifraud Node SDK 0.16.1, SOS Node SDK 0.12.1
and FHIR Data Utils 0.8.9 with the SOS PostgreSQL Vault at `64f201af`.
The real local browsers ran CH Personal `06740da` with its published
SOS Node SDK 0.12.0 and CH Professional `8c9b103b` with 0.12.1.
Both recovered the original PDF and its linked unsigned R4 and R5 views.
The test verified access withdrawal and preserved the authorized original
during the simulated payer outage. Four checks passed. This reuses the
recorded browser handoff and a synthetic EHR and payer.

A second local composition on 2 January rejected a payer allocation with
either the wrong currency or the wrong total against the verified clinic
UBL before reading any provider receipt. The holder could still download
the exact PDF. The composed run used Firestore, the registered Gateway
and the current billing worker. Chromium recovered the original and the
unsigned R4 and R5 projections through CH Personal `acdc3b4` and CH
Professional `8c9b103b`. It used the earlier emergency Task and Encounter
handoff and local synthetic payer and clinical authorities. All four
composed checks passed.

The same Gateway revision, `d987034`, then passed five checks against a
native PostgreSQL 17.6 instance using the SOS Vault adapter. The run
reused the earlier clinical Task and Encounter handoff. The synthetic
clinical system and payer exercised the direct payment, reimbursement,
deductible, coinsurance and out-of-pocket maximum cases. The Gateway
withheld settlement before any provider receipt lookup when the amount or
currency differed from the signed UBL. Chromium in both health portals
recovered the signed PDF and separate unsigned FHIR R4 and R5 views.
The run also recovered the committed invoice and receipts from independent
Vault connections, and verified authorization withdrawal and payer
unavailability. This is local acceptance with synthetic clinical and
payer authorities.

The PostgreSQL Vault repeat used the retained emergency Task handoff,
CH Professional `6bff884d`, CH Personal `d183bc4`, Antifraud Node
`0.14.0`, SOS Node `0.11.2` and FHIR Data Utils `0.8.8`. The clinical
worker filed the exact PDF and UBL in the Vault, obtained the issuer's
registered proof and waited for the recipient's readback. The four
adjudication scenarios exercised independent Encounter and Claim bindings.
The configured Gateway recorded payment and reimbursement through encrypted
Communications. A separate PostgreSQL client recovered the same balances.
Both CH handlers obtained the original PDF and R4 and R5 projections. An
unavailable payer withheld the settlement while the original remained
available. The test also withdrew access during a file read and withheld the
response, verified that the holder could still read the original, and checked
that the former direct settlement collections stayed empty.

To repeat, use the SOS PostgreSQL Vault fixture described in
[Architecture](ARCHITECTURE.md), along with the retained emergency handoff
and the exact health portal package versions. Set
`ANTIFRAUD_TEST_HEALTH_REGISTERED_SETTLEMENT=true` and
`ANTIFRAUD_TEST_HEALTH_SETTLEMENT_WORKER=true` in the settlement composition.
This repeat uses a synthetic payer and EHR and the real portal server
handlers. The start-care evidence comes from the retained browser handoff.

The 2026-12-30 UTC recheck with Antifraud Node candidate `57a1a95` reused
the browser's persisted Task handoff with the synthetic clinical system
and payer. It recovered the signed PDF and unsigned FHIR R4 and R5 views
from both portal handlers, verified the committed receipt and exercised
payer outage and grant withdrawal through the registered Gateway.

The composition now supplies the CH Professional delivery worker with
the receiver's own scoped token and registered custody. It reads both issued
originals through encrypted POST before confirming delivery. After withdrawal
of receiver custody, an exact delivery replay withholds confirmation. After
restoration the replay recovers the registered proof and the same originals.

The December 30 UTC recheck used CH Personal `422a51b`, CH Professional
`f54f0974` and Antifraud Node candidate `0c00d4a`, plus the retained Task
handoff from the registered human emergency browser run. The composed worker
used the scoped synthetic EHR and payer over HTTPS. The case matrix recovered
the same confirmed values for direct payment, reimbursement, deductible and
out-of-pocket maximum. A payer outage withheld the balance while the
holder retained the verified invoice. Both portal server handlers recovered
the exact invoice PDF and the unsigned R4/R5 views. Withdrawing the
Professional disclosure removed document access while the separately
authorized settlement read continued. These results cover local handlers
with synthetic authorities and the retained clinical Task.

 The other source fixtures are the
payer and the payment receipt provider. The final PDF and FHIR reads invoke
the real portal handlers directly. Each handler reuses the shared SDK to
request the signed invoice evidence over encrypted DIDComm POST. The patient
and delegated clinic have independent registered credentials and keys.
Direct invoice verification GET is denied on the registered Gateway. Grant
withdrawal removes the clinic's delegated route to the patient's index.
The patient retains access. The clinic retains access to its separately
authorized settlement summary.

The 2026-12-29 composition used Personal at `224cbe0` and Professional
at `5d29d117`, with packed SOS Node `0.11.2` (`e315f24`), Antifraud Node
`0.7.0` (`2ea812e`) and FHIR Data Utils `0.8.8` (`d9c3dec`) candidates.

The 0.9.0 Antifraud Node candidate repeated this settlement composition
using the persisted Task handoff from the local human emergency browser run.
The test recovered the reimbursed invoice from the actual CH Personal and
Professional handlers and separately checked direct payment and reimbursement
against the configured local Gateway. The payer and payment evidence were
synthetic. This is local composition evidence for the same candidate used
to verify the registered Antifraud browser downloads.

The registered emergency invoice run used CH Personal at `422a51b`
and CH Professional at `0b7c54b8`. The local trusted authority loaded
published `antifraud-sdk-node-ts@0.9.1`, `sos-sdk-node-ts@0.11.2` and
`fhir-data-utils-ts@0.8.8`. The configured Gateway used Firestore Emulator
for admitted sessions, grants and Communication jobs. The test traced both
portal handlers to the submit and result POST routes on the loopback
Gateway and compared the recovered PDF byte for byte. The synthetic payer
and payment evidence remained independent of the signed document.

Set `ANTIFRAUD_TEST_HEALTH_PERSONAL_BROWSER=true` to extend the same
composition through Chromium on the real Personal invoice page. Use a
clean Personal checkout with its locked Next.js and Playwright dependencies
installed. The test runs the committed checkout in a temporary directory over
local HTTPS. It reads the committed reimbursement, downloads the exact
original PDF and both unsigned FHIR projections, verifies the original link,
and checks that a payer outage still permits the PDF download. A separate
browser session and the original session after withdrawal both receive a
denial. The test uses a synthetic session authority and traces invoice reads
through encrypted POST to the same configured Gateway.

The December 30 UTC recheck ran Personal `d183bc4` with the retained
emergency Task handoff, synthetic payer and the registered settlement
profile. Chromium downloaded the exact original PDF and the two linked
FHIR views. During the payer outage the balance became unavailable and
the PDF remained downloadable. A separate session and the original
session after withdrawal were both denied. The registered Gateway trace
used only the encrypted submission and result POSTs.

Set `ANTIFRAUD_TEST_HEALTH_PROFESSIONAL_BROWSER=true` to run the
Professional browser case against the same committed invoice. Chromium
opens the Professional invoice review page and uses its original PDF and
FHIR download controls. The delegated installation recovers the exact PDF
and both linked, unsigned FHIR exports. The December 30 UTC recheck
used Professional `efe2bdb8` with the retained emergency Task handoff
and the synthetic payer. The registered Gateway trace contained encrypted
submission and result POSTs for the document and settlement operations. A separate session is denied. After the holder
withdraws the copy-access grant from the patient's Antifraud Personal
index, the same Professional session can no longer download the patient's
indexed PDF or derived FHIR representations. The clinic's own issued
invoice and the documents already delivered to the payer are outside this
grant. The clinic's separately authorized settlement summary remains
available until the test withdraws the Professional session. The case
does not change the policy or the payer's claim-specific permissions. This case
covers the addressed invoice review page with a synthetic session authority.
Discovery from the encounter workspace and hosted sign-in remain separate
acceptance work.

A combined local recheck used Professional `8e4c3690` and Personal
`d183bc4` in the same settlement composition. Both browser sessions
downloaded the same original PDF and the linked FHIR views for one issued
invoice. The clinic's delegated withdrawal withheld its downloads and
preserved its separately approved settlement lookup. The patient could
still download the PDF during a payer outage.

Set `ANTIFRAUD_TEST_HEALTH_REGISTERED_SETTLEMENT=true` with the published
`antifraud-sdk-node-ts@0.11.0` in the authority fixture directory to test both
balance routes with direct settlement GET disabled. The Professional
balance uses the clinic billing assignment and custody independently of
the delegated document grant. The browser trace for each portal must
contain only encrypted Gateway submit and result POSTs for the PDF,
FHIR projections and balance. The test checks the same persisted
reimbursement, payer outage, withdrawal of the document grant and
withdrawal of the browser session.

The December 30 UTC browser recheck used the same committed CH Personal
`422a51b`, CH Professional `f54f0974` and packed Antifraud Node
`0.12.0` candidate `2f0ebed` as the paid-invoice run. It reused the
persisted emergency Task handoff with synthetic EHR and payer sources.
Both browsers recovered the confirmed reimbursement, exact PDF and linked
unsigned R4 and R5 projections through the registered Gateway. During payer
outage, the patient's PDF remained available. Withdrawing the clinic
session's delegated grant to the patient's index withheld the indexed
PDF and derived projections while preserving separate settlement access. Withdrawing the session then denied that
access. The settlement worker recorded and recovered the receipt through
encrypted Communications.

The repeat of this composition used the holder's registered SDK to grant,
list and withdraw the clinic's access to the copy indexed for the patient.
The configured Gateway denied direct grant reads and deletes. The holder's
encrypted revocation removed the grant from the active list. After that
commit, CH Professional lost access to the indexed PDF and both FHIR
representations and kept access to its settlement summary until its session
was closed. CH Personal still retrieved the exact original during the
payer outage. The gateway trace confirmed encrypted submit and result POSTs
for grant management and for both document and settlement reads.

Set `ANTIFRAUD_TEST_HEALTH_SETTLEMENT_WORKER=true` for the receipt worker.
The authority fixture uses the same exact npm version to record the provider
receipt, read it back and retry from a fresh Professional process.

The local HTTPS readback also exercised the real Professional emergency
invoice worker. Set `ANTIFRAUD_TEST_PROFESSIONAL_CLINIC_WORKER` to its
absolute module path alongside the SDK test input. The fixture bound
the emergency billing job to an encounter and began with an already
filed invoice. The worker confirmed the version only after the authorized
recipient read the exact PDF and UBL through encrypted Gateway POSTs.
Withdrawal during the read withheld the result. This covers registered
recipient readback with Firestore emulation. The hosted billing authority,
EHR and recipient enrollment need a full deployed acceptance journey.

### Professional licence purchase and accounting retrieval

The readiness authority returns an opaque digest of the verified recipient
organization and tenant. The Professional BFF seals it with the index and
HTTPS intake address. The worker compares all three fields before requesting
approval or sending originals. A new organization at the same address is
refused. Rotation of custody for the same organization and tenant preserves
the digest and still requires live enrollment. A paid order whose Checkout
reference lacks this binding remains confirmed with invoice delivery pending.
[Authority contract](../test/professional-licence-invoice-authority.test.mjs)

A separate worker readback test starts from an already filed invoice
and its registered proof. Set
`ANTIFRAUD_TEST_PROFESSIONAL_LICENCE_WORKER` to the absolute path of
the Connect Health Professional worker module and use the configured
SDK test input. The actual worker and buyer SDK read the signed PDF,
UBL and separately bound receipt over the registered Gateway's encrypted
HTTPS POSTs. Firestore emulation provides durable request and response
storage. It compares the returned receipt to the issued bytes and
withholds confirmation when the buyer's enrollment is withdrawn
during the read. This case exercises readback after filing. Configure
the live authority and repeat the full purchase with deployed custody
to establish Test Network acceptance.


The paid local composition used an actual Stripe Sandbox Checkout for
CAD 2.50 and a synthetic tenant. SOS Gateway rejected the unpaid Checkout
and a mismatched tenant. After payment, concurrent confirmation and
replay recovered one licence order, two seats and the same issued PDF,
UBL and receipt in the local vault. The registered Communication test
accepts that exact FHIR collection via
`ANTIFRAUD_TEST_PAID_CHECKOUT_INVOICE_BUNDLE` and signs its invoice manifest
with the enrolled local test issuer. The real ERPNext worker reads the
private originals, recovers one unpaid accounting draft on retry, and loses
access after withdrawal of the UBL grant. Deployed organization admission,
licensed-seat persistence and target-network ERP enrollment remain separate
acceptance steps. [Registered HTTPS and ERPNext composition](../test/firestore-invoice-communication-http.emulator.mjs)

On 2026-12-30 UTC the combined acceptance used the exact retained
CAD 2.50 collection from that Stripe Sandbox purchase. It used Gateway
`02c1729` and the packaged Antifraud Node candidate `0c00d4a`.
No new checkout was created. Both real Antifraud portals downloaded the
original PDF, UBL and receipt in Chromium. CH Personal returned the same
PDF and unsigned versioned FHIR R4/R5 views. The enrolled ERPNext
installation read back one unpaid CAD 2.50 accounting draft with all
three exact private attachments. A retry recovered the same draft.
A different installation received no grant and could not read the
original. Withdrawing the UBL grant withheld the linked receipt and stopped
another import. The Gateway trace for the ERP installation contained only
registered encrypted POSTs.


SOS Gateway supports a zero-EUR sandbox Checkout and a separately configured
positive-price Professional sandbox Checkout. The positive-price path needs
the approved sandbox key, live sandbox verification and the Professional
return configuration. The zero-price local regression used the SOS Gateway
invoice builder
(`0768efa25c0d0422bf4246dddfa5bbdba4c3700c`) with a synthetic
completed Checkout. The resulting FHIR collection supplied the exact PDF,
UBL and `no-payment-required` receipt through the shared FHIR reader.
The Antifraud browsers recovered all three originals. ERPNext required an
explicit EUR payable account and read back a EUR 0.00 draft with all three
private attachments. A retry returned the same draft and withdrawal of the
UBL authorization blocked receipt retrieval and another import. The fixture
did not contact Stripe or create a payment.

For this case, point `ANTIFRAUD_TEST_ZERO_CHECKOUT_INVOICE_BUNDLE`
to a synthetic FHIR collection emitted by the SOS Gateway licence invoice
builder for issuer `org:supplier` and recipient
`urn:tenant:checkout-fixture`. Use a confirmed zero total and the
`professional` item. Set `ANTIFRAUD_TEST_ZERO_SANDBOX_CHECKOUT=true` and
`ANTIFRAUD_TEST_ERPNEXT_EUR_PAYABLE_ACCOUNT` to the isolated ERPNext
installation's approved EUR account. Configure the test exchange rate in
ERPNext when the company uses another base currency. Enable both browser
portals and the real local accounting worker in the encrypted HTTPS
composition. This shares the standard paid CAD case's trust checks.


A composed local run started from a confirmed CAD 2.50 order in the SOS
professional licence manager. The Checkout adapter returned synthetic
sandbox responses. Repeated confirmation retained the issued PDF, UBL
and separate checkout receipt. The shared FHIR reader recovered the
exact stored inputs. The sender SDK delivered all three files to the
configured document Gateway. A separately admitted seller signed the
canonical invoice manifest with ML-DSA-65 and the Gateway validated
and registered the detached proof for the PDF and UBL.

The buyer read the three originals and granted both signed invoice
representations to the accounting installation. Using its own signed
credential, the installation discovered the invoice and recovered all
three exact files. Real local ERPNext read back one CAD 2.50 draft with
three private attachments. A second import returned the same draft.
Another organization and another accounting installation were denied.
Removing the UBL grant stopped receipt retrieval and a subsequent
import by the original installation. The issued invoice and the
checkout receipt retained separate evidence bindings.
For a registered buyer, encrypted invoice verification can identify the
checkout receipt when the buyer can read both signed representations and
addressed intake has completed the matching receipt. Its
`checkoutReceiptArtifactId` identifies a separate artifact. Registered
consumers retrieve it through the version-pinned `checkout-receipt` chunk
operation in a Communication. The Gateway rechecks access to the original
pair and the receipt before releasing bytes.

The [Professional browser harness](../test/firestore-addressed-invoice-intake.emulator.mjs)
uses a signed licence invoice and protected receipt in the configured local
Gateway. It opens the actual Documents workspace, compares the three
downloaded originals, and denies a copied receipt URL in another buyer
account and after session withdrawal. To run this composition, set
`FIRESTORE_EMULATOR_HOST` to an isolated loopback emulator and
`ANTIFRAUD_TEST_CHECKOUT_PORTAL_ROOT` to a Professional checkout with the
candidate SDK installed. Use `ANTIFRAUD_TEST_CHECKOUT_SDK_MODULE` for that
SDK's built entrypoint and `ANTIFRAUD_TEST_PLAYWRIGHT_MODULE` for the installed
Playwright entrypoint. Run the addressed invoice intake emulator test.
This uses synthetic sessions and signed provider fixtures. The Stripe
sandbox purchase, ERP import and deployed login retain separate acceptance.

The SOS Gateway professional licence Offer on main at `f9ed4fb5`
supports a server-configured sandbox unit price and currency. The price
and quantity of the resulting Offer are bound to the approved Checkout
Session, tenant and Offer reference. On 30 December 2026 UTC the Gateway's
actual Offer and verification helpers contacted Stripe Sandbox with the
authorized restricted credential. They created an Offer for two CAD 1.25
seats, recovered the same Checkout Session on retry and refused to confirm
the Order while Stripe reported it unpaid. The hosted Stripe form then
accepted a Stripe test card and redirected the browser with the original
Checkout Session ID. The SOS verification helper read back a completed
CAD 2.50 payment, returned the same result on retry and denied use of
the session with a different tenant or amount. The return landed on a
controlled test page. Four focused SOS Gateway suites passed 27 tests,
including local invoice persistence and replay using provider fixtures.
The next run completed the same hosted payment through the SOS
professional order service with its local vault adapter. Replaying the
Order returned the same collection and left exactly two new seats.
The original PDF, UBL and payment receipt from that collection were used
in two local Gateway compositions. The addressed intake wrote all three
files to the buyer's protected index, retried the delivery and recovered
the same receipt after restart. It verified the invoice pair under the
enrolled synthetic seller and denied a different organization and a
withdrawn buyer. The registered HTTPS composition used the exact same
originals with the published Antifraud Node SDK 0.13.0. Both Antifraud
browser portals and ERPNext recovered the byte-identical files, a retry
returned the same ERPNext draft, and a different accounting installation
or withdrawn grant could not recover them. The CH handlers returned the
exact PDF and linked unsigned R4 and R5 projections.

On 1 January 2027 UTC, the local CH Professional browser admitted a
synthetic healthcare organization and completed a new paid Stripe Sandbox
Checkout. The BFF retained the confirmed Order while invoice delivery was
pending. Replaying that same private handoff on 2 January UTC with no new payment verified
the paid provider session, signed and read back the exact PDF and UBL,
and recovered the original receipt from the buyer's Antifraud Professional
index. The mounted real ERPNext worker imported the same version twice.
A separate enrolled employee could read the originals, and the foreign
organization, different ERP installation and withdrawn grants were denied.
CH Personal also returned the exact PDF and its linked unsigned FHIR R4
and R5 projections locally. The fixture used the Gateway's pinned Antifraud
Data codec, `fhir-data-utils-ts@0.8.8`, `sos-sdk-node-ts@0.12.0` and
`antifraud-sdk-node-ts@0.14.0`. The isolated ERPNext sandbox needed the 2027
fiscal year to accept the draft. This run joined capture and delivery by the
same Order after a fixture restart.

A second run on 2 January 2027 UTC passed from start to finish in one local
Playwright execution. The registered SOS Chain controller cancelled the
first actual Stripe Sandbox Checkout with three seats, paid CAD 2.50 for
one seat in a new session, and verified four seats after payment and replay.
The BFF returned the registered proof for that same Order. The Antifraud
Gateway accepted, signed and disclosed the original PDF and UBL, and
preserved the exact payment receipt. A separate buyer employee and the real
ERPNext installation recovered the originals through encrypted HTTPS. The
ERPNext import returned the same draft on replay, denied a different
installation and withheld further access after withdrawal. The same run
also rejected a foreign organization and a withdrawn staff assignment. The
local Chromium case and all six registered HTTPS fixture checks passed.
This evidence uses isolated local authorities and the Stripe sandbox.

The local browser relay runs with `node test/run-professional-licence-browser-relay.mjs`.
Configure the exact loopback SOS and Antifraud intake origins in
`ANTIFRAUD_TEST_PAID_CHECKOUT_ISSUER_ORIGIN` and
`ANTIFRAUD_TEST_PAID_BROWSER_INTAKE_ORIGIN`, the synthetic managed tenant in
`ANTIFRAUD_TEST_PAID_BROWSER_TENANT_ID`, and the sandbox Stripe key privately
in the relay environment. Use the same leased SOS TLS profile and the
PostgreSQL Vault, Firestore emulator and worker packages from the registered
HTTPS fixture. The relay first authenticates the sandbox ERPNext destination.
It emits the paths of a private mount and an outcome file. The first exact
paid Order starts the registered acceptance run. The portal can retry that
same payment after delivery completes, and the outcome appears only if the
fixture verifies recovery of the exact originals, ERPNext replay and
withdrawal. The outcome is scoped to the exact registered invoice version.

For a fresh browser purchase, the local `startProfessionalLicencePortalBridge`
can take an absolute `captureOrderPath`. Launch the existing Professional
browser runner with that bridge as `LOCAL_STRIPE_INVOICE_DELIVERY_MODULE` and
with its actual enrolled authority. The bridge records the confirmed Order,
Checkout session and sealed buyer destination in a private file. It keeps
the first exact handoff and refuses to replace it with a different one. The
capture does not include browser credentials or the submit response.

Pass that file as `ANTIFRAUD_TEST_PAID_CHECKOUT_PORTAL_HANDOFF` for the
persisted registered-worker and ERPNext test. Configure the exact local SOS
issuer origin in `ANTIFRAUD_TEST_PAID_CHECKOUT_ISSUER_ORIGIN`. The pinned SOS
SDK checks the unchanged Order and extracts its issued collection. This mode
uses the sealed buyer intake port and scope and the exact Checkout ID from
the handoff, so keep that isolated intake port available for this fixture.
Enroll the synthetic buyer with the tenant and organization used by the
registered HTTPS test so the independently resolved buyer scope matches.
Use the handoff alone as the input for the Order and Checkout session. The
full browser run requires a mounted issuer and enrolled buyer, staff and
ERPNext custody. The handoff contract and a replay of that handoff are not
by themselves browser or Test Network acceptance.

Set `ANTIFRAUD_TEST_PAID_CHECKOUT_INVOICE_BUNDLE` to the absolute path of
the original, unmodified SOS order collection. Use the isolated
`ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE` with FHIR Data Utils 0.8.8 and
run the addressed intake and registered HTTPS tests against a loopback
Firestore emulator. For the registered Professional worker run, supply the
exact completed Checkout ID in `ANTIFRAUD_TEST_PAID_CHECKOUT_SESSION_ID`
and the private Stripe test credential in `ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY`.
The live composition exercises the same payment resolver used by the trusted
issuer. The worker passes the exact completed Checkout ID inside its protected
handoff. Before filing, the resolver checks the Offer identifier, buyer tenant,
currency and total directly with Stripe and reopens the current approval.
A denied or retargeted job does not query Stripe. Keep the
provider credential and Checkout ID in local test configuration. If a new
collection uses a different configured SOS HTTPS issuer, supply its origin in
`ANTIFRAUD_TEST_PAID_CHECKOUT_ISSUER_ORIGIN`. Both tests validate the invoice issuer, buyer
reference and the CAD 2.50 sandbox receipt before using the files. The
two test compositions use separate stores, synthetic enrollment and
local signing custody. The SOS Professional order UI, real enrolled
customer and issuer custody, the single deployed transaction through
delivery and ERP, and deployed ledger write and readback remain open.

A fresh local acceptance run started from the SOS Gateway professional
Offer service for a synthetic registered buyer. Chromium completed the
Stripe-hosted Sandbox Checkout for two seats at CAD 2.50. The Gateway
verified the payment, allocated exactly two seats and returned the same
invoice collection on Order replay. The subsequent registered
Antifraud worker independently reconfirmed that exact Stripe session
against the recorded Offer, buyer, currency and amount. It registered the
signed PDF and UBL and verified the original checkout receipt. ERPNext
returned the same draft on retry, read the three private originals and
lost access after withdrawal of the UBL grant. The CH Personal handler
read the exact PDF and linked unsigned FHIR R4 and R5 projections.

This run started at the local SOS Gateway service with fixture enrollment,
and opened Stripe Checkout in Chromium. Browser entry through CH Professional
and Test Network acceptance remain open.

The Vault delivery composition can revalidate an archived paid Order directly
with Stripe Sandbox before filing the unchanged PDF, UBL and payment receipt.
It uses the same authorized Stripe payment verifier as the issuer. The
document Gateway stores the exact bytes, delivery receipts and checkout
association in its SOS PostgreSQL Vault. A new Gateway and an independent
Vault client recover the same receipt. Another recipient cannot recover it,
and an exact retry preserves the original delivery reference. This is a
replay of a previously paid Order.

To repeat, run the addressed intake emulator test with the SOS PostgreSQL
Vault fixture and the archived-Order options above. Pass the Sandbox
Checkout ID and credential via the private test environment. The browser
start and ERPNext import for a newly paid Order remain separate gates.

The mounted licence worker also supports the isolated PostgreSQL Vault
composition. Its buyer starts with an empty invoice index and proof store.
The worker reads the current Stripe Sandbox payment and files the three
exact originals with separate issuer and buyer custody. Independent Vault
readback verifies the approval, the signed invoice, three delivery receipts
and the checkout association before the accounting client starts.

The fresh paid PostgreSQL profile also runs the executable selected by the
CH Professional browser's accounting runner. It mounts the enrolled
accounting custody through an owner-only test socket and supplies a private
configuration for the exact buyer source, HTTPS Gateway and ERPNext
installation. The process uses the pinned SDK and only encrypted POST to the
Antifraud Gateway. It imports the same paid version twice, checks the exact
private PDF, UBL and receipt in ERPNext and returns the same draft. A second
installation is denied. Withdrawing the UBL grant blocks the executable on
retry, and a separate Vault reader confirms that the PDF grant is still active
and the UBL grant is revoked.

On 2 January 2027 UTC the registered worker reopened an archived paid
Sandbox licence using the published Antifraud Node SDK 0.16.1, SOS Node
SDK 0.12.1, FHIR Data Utils 0.8.8 and the shared SOS PostgreSQL Vault at
`64f201af`. Stripe independently confirmed the same completed session.
The mounted worker registered the signed PDF and UBL and the original
payment receipt. A separate installation was denied, and real ERPNext
replayed the same draft and withheld originals after the applicable
grant withdrawal. CH Personal reopened the PDF and its separate unsigned
FHIR views. All six registered HTTPS checks passed. This run reused an
existing paid Order.

Gateway `d987034` repeated those six registered HTTPS checks on native
PostgreSQL 17.6 through the SOS Vault. Stripe Sandbox confirmed the archived
paid Order and the worker registered the original PDF, UBL and payment
receipt. The real ERPNext installation read the three private originals on
the same draft on retry. The Gateway denied a different installation and
withheld access after withdrawal. The replay created no new charge.

On 31 December 2026 UTC, this profile passed eight registered HTTPS tests
using a newly paid CAD 2.50 Stripe Sandbox Checkout and the shared SOS
PostgreSQL opener. The purchase started at the SOS Offer service and was paid
in Chromium. The CH Professional browser purchase and return through the
registered worker with this accounting configuration remain an acceptance gate.

A second new paid Sandbox order verified that a buyer employee could read the
exact PDF, UBL and payment receipt from the newly filed version. The employee
used separate signing and encryption custody and a read-only assignment for
the buyer's organization. Withdrawing that assignment withheld another read.
A foreign organization was denied. The separately enrolled ERPNext
installation still imported all three originals and returned the same draft
on replay. Its access was then withdrawn independently. The eight local
registered HTTPS tests passed without skips using the shared SOS PostgreSQL
Vault. The payment started at the local SOS Offer service.

For the archived-draft regression, set
`ANTIFRAUD_TEST_ARCHIVED_ERP_DRAFT_CONFLICT=true` only for a previously paid
Order with a known ERPNext draft from another signed version. The test
independently reads that draft, verifies all three exact originals through
the Gateway, checks that ERPNext refuses the conflicting import and rereads
the unchanged draft. Revoking the UBL also withholds the checkout receipt
from the accounting installation. The normal paid profile requires a
successful and idempotent ERPNext import.

A follow-up reopened the same paid Sandbox session directly from Stripe and
started with no issuance approval for that invoice. The Professional worker's
first delivery attempt was blocked before any filing request. Once the
test billing authority accepted the exact confirmed Order, the worker
prepared one protected approval using the exact original identifiers,
filed and read back the three originals, and returned the same registered
proof on retry. Local ERPNext returned the same CAD 2.50 draft. The
deployed billing authority and the browser entry are separate gates.

The paid-order readiness regression checked the exact Offer, current issuer
and buyer enrollment before filing. A different buyer, another Offer or a
withdrawn buyer or issuer could not pass the check. The readiness request sent
no invoice or filing operation. It returned the registered buyer index
and exact HTTPS intake service for the protected checkout reference. A
changed intake service withheld approval and filing. With the original
destination restored, the Professional worker signed and delivered the
unchanged 2.50 CAD paid collection over registered HTTPS.
ERPNext recovered the three original files and returned the same draft on
retry. The configured CH Personal handler recovered the PDF and the unsigned
R4 and R5 views. This run used a previously paid Sandbox collection and
synthetic enrollments over local Firestore.

Both CH Professional billing workers supply independent supplier custody to
the Node SDK. The worker allows only encrypted POSTs to the approved buyer
intake and receipt routes and rechecks the approval before using custody.
The clinic worker repeated delivery from the scoped EHR of the retained
emergency Task. Both health portal handlers recovered the same PDF and linked
unsigned FHIR views. Withdrawing supplier custody blocked the next delivery
attempt without erasing the issued invoice.

The licence worker rechecked the retained paid Sandbox Order through Stripe,
then delivered and verified all three originals over encrypted POST. The
ERPNext sandbox already held a draft for that invoice number under the
earlier manifest profile. The worker withheld import when it found the
different proof version and left the older draft in place. The combined
paid acceptance requires a fresh invoice number from a new confirmed Order.
A separate fresh synthetic invoice completed the real ERPNext import.
Replay returned the same draft and grant withdrawal blocked retrieval of
its protected originals.

On 1 January 2027, the configured Gateway and shared Firestore Vault
rechecked the exact open Checkout against Stripe Sandbox. The test refused a
changed Checkout URL, denied a withdrawal during the provider read and
expired the session unpaid. ERPNext separately authenticated its sandbox
accounting credential. CH Professional `059a7df7` requires a mounted
readiness authority before asking the SOS Gateway to create the paid Offer.
The combined portal purchase still requires the buyer's enrolled intake
authority and a separately authorized accounting installation in the same
local runtime.

The fresh paid licence run on 30 December 2026 used the SOS Gateway Order
manager at `b261d16e`, the Antifraud Gateway at `d5509de` and the CH
Professional billing worker at `9b7ed830` on Node.js 26.15.1. It used
the packed Antifraud Node candidate from `f0890f2` and the SOS Node
candidate from `a298a1f`. The synthetic controller started a new CAD 2.50
Checkout from the Order manager and completed it in Chromium on Stripe
Sandbox. The manager withheld fulfilment before payment and denied a
different controller. After Stripe confirmed payment, replay returned the
same Order and the in-memory vault contained exactly two seats.

The mounted CH Professional worker reconfirmed the new paid session with
Stripe and filed the exact PDF, UBL and checkout receipt over encrypted
HTTPS. ERPNext imported a new draft, returned the same draft on retry,
and could no longer retrieve the complete invoice after a grant was
withdrawn. An independent installation was denied. The configured CH
Personal handler read the exact PDF and linked unsigned FHIR R4 and R5
views. All eight tests in the integration run passed. Order creation used
the local manager with synthetic controller registration and in-memory
persistence. The CH Professional browser entry, deployed custody and
Test Network ledger acceptance remain separate gates.

On 30 December 2026, a live Stripe Sandbox probe opened an unpaid CAD 2.50
Checkout for a synthetic buyer and exact Offer. Readiness accepted the
authorized Offer. Withdrawing its authorization during a second live
provider read withheld the Checkout handoff and invalidated the prior
readiness result. The probe expired the session unpaid. It exercised the
issuer-side readiness check before portal entry or invoice filing.
[Readiness regression](../test/professional-licence-invoice-authority.test.mjs)

The composed Professional authority independently read a fresh CAD 2.50
Stripe Sandbox Checkout with its issuer's test credential. It returned the
synthetic enrolled buyer index for the exact open URL, rejected a changed
URL, and refused invoice approval while the same Checkout was unpaid.
Withdrawing the synthetic enrollment invalidated the readiness result.
The temporary Checkout was expired unpaid. This verifies the Stripe
boundary of the composed authority. The browser start, deployed issuer
enrollment and end-to-end accounting import retain their own acceptance
gates.

The named Professional document source reopened the buyer's protected
filing assignment through an independent Firestore emulator client. The
same authority prepared the exact destination for a live Stripe Sandbox
Checkout. An enrollment recorded only in Personal, a different tenant
or an alternate intake origin could not open Stripe readiness. Revoking
the Professional filing assignment during provider readback withheld the
result and invalidated the previous readiness. The Sandbox Checkout was
expired unpaid.

In a later fresh run on 30 December 2026 UTC, published dependencies and a
clean SOS Gateway source archive at `b261d16e` built successfully on
Node.js 26.15.1. All 38 focused checkout, payment confirmation, Offer and
seat commitment tests passed. The actual Offer service created a new
two-seat CAD 2.50 Checkout with the authorized Stripe Sandbox key. The
provider returned the matching tenant, Offer, amount and currency with
payment still pending. The Order service denied an unrelated controller and
denied confirmation of the unpaid session. The local vault still held zero
new seats. The hosted page did not render payment fields in Chromium.
The fresh run ended before payment, invoice issuance or accounting import.
The temporary Sandbox sessions were expired unpaid.

On 31 December 2026 UTC, the retry completed a new CAD 2.50 Stripe Sandbox
payment for two professional licences. The local SOS Offer and Order
service from `bb3f92bf` issued the Offer with an in-memory Vault. An
unrelated controller and an unpaid confirmation were denied. Chromium
found the card fields and Pay button inside the Stripe-hosted frame.
Stripe then reported the new session complete and paid. Repeating SOS
confirmation returned the same Order collection.

That exact, unmodified collection and its Checkout ID fed the registered
HTTPS acceptance test against Antifraud Gateway `b4ef6e7`. The CH
Professional delivery worker came from `6bff884d`. Installed packages
included Antifraud Node SDK 0.14.0, SOS Node SDK 0.11.2 and FHIR Data Utils
0.8.8. The worker independently matched the paid Stripe session to the SOS
Order, obtained the organization proof and filed the exact PDF, UBL and
payment receipt into an empty SOS PostgreSQL Vault. A second connection
matched the stored bytes and the receipt binding. The accounting worker
recovered the three originals over registered encrypted HTTPS POST and
read back one CAD 2.50 draft in the ERPNext sandbox. A retry returned that
draft. A different installation was denied, and withdrawing the UBL grant
blocked the receipt and further import. All eight registered HTTPS tests
passed with zero skips.

The test starts the purchase at the SOS Offer service and exercises the
real hosted payment page, then hands the exact Order collection to the
configured delivery worker. The SOS Chain portal purchase and return path,
and the same journey under the enrolled OVH deployment identities, remain
release gates.

With the invoice Communication queue moved into the SOS PostgreSQL Vault,
a separate CAD 2.50 Sandbox collection from the automated Chrome payment
was read back through the registered Professional worker and ERPNext.
The worker verified the completed session directly with Stripe, then filed
the signed PDF, UBL and receipt. ERPNext recovered the three exact private
originals by encrypted POST, returned the same draft on retry and lost
access on grant withdrawal. Eight tests passed without skips. The configured
profile test independently confirmed exact job replay, concurrent lease
fencing, host and assignment isolation, and an empty former direct Firestore
job collection. The PostgreSQL test also verified physical cleanup of
expired multipart jobs using the SOS Vault adapter merged at `7365cf05`.
It tested cleanup on Gateway startup and concurrent explicit maintenance
passes. The current reply, another host and a separate history section
remained available. Repeat the cleanup check under the deployed identity.

A later local run used the registered-request dispatcher with a synthetic
confirmed FHIR collection and the actual invoice intake and signing routes.
The ERPNext sandbox returned the same CAD 2.50 draft on retry and each of
its three private attachments matched the exact delivered bytes. A different
installation and the destination support account were denied. Withdrawing
the UBL disclosure after the source snapshot on an existing-draft retry
withheld the draft confirmation after ERPNext readback. The destination
retained its three original attachments.

This run used an emulated Firestore document index, synthetic organization
admissions and an explicit fixture policy with no separate receiving
document for this licence order. Live Stripe sandbox confirmation,
production enrollment and Test Network remain separate acceptance steps.

On 2026-12-29 the accounting worker also exercised withdrawal during
the final purchase draft read in the real local ERPNext installation.
The source authority and licence documents were synthetic. The PDF and
XML were already attached when that authority was withdrawn. The
withdrawal withheld the JSON receipt write. After restoring permission,
two runs recovered the same unpaid CAD 2.50 draft. The ERPNext readback
returned the three exact private files with one draft creation and one
write per file. A separate unassigned ERPNext account received HTTP 403
when requesting the draft or any of its three private files.

### Future invoice portal candidate

Personal and Professional both use `StandingInvoiceAccessWorkspace` from
`antifraud-portal-components-react` inside the saved invoice accounting
panel. Their session-bound routes at `/api/documents/standing-invoices`
delegate to `serveConfiguredStandingInvoicePortal` from
`antifraud-sdk-node-ts`, which calls the protected Gateway client. The
shared component tests cover explicit consent and withdrawn permission
readback. The shared server tests cover same-origin requests, enrolled
connections and the minimum browser response. Both buyers use the same
commercial workflow and each uses its own fixture identity. No clinical
profile is involved.

The Node.js 24 candidate used temporary packages, both real Next.js
portals, the configured document Gateway, protected Firestore emulation and
local ERPNext. Each buyer authorized one accounting connection from a
saved invoice. ERPNext discovered the next approved invoice automatically
and read back its purchase draft and exact original. The buyer reloaded the
portal, reopened the same reference invoice and withdrew the active rule.
The same ERP installation then lost access to both originals. The
supplier, accounting installation and buyer logins were isolated
fixtures.

On 2 January 2027 UTC both portals repeated authorization and withdrawal
through the registered BFF with the exact Antifraud Node SDK 0.16.1
candidate from `a05094a`. The local browser fixture accepted only encrypted
POST to the Gateway, read the same enrolled connection and invoice reference
from the Firestore Vault, and confirmed that the persisted rule was withdrawn.
The seven configured Gateway checks passed. Hosted portal custody and
Test Network authority remain separate acceptance steps.

### Tenant-scoped originals in the configured document Gateway

The configured Gateway selects confidential storage using the verified
tenant before uploading an original or returning it by exact reference.
Invoice verification, issuance and accounting disclosure read uploaded
originals through the same scoped storage. The built-in repository binds
the tenant, owner and exact original within the encrypted record. Two
accounts with the same organization reference can upload the same bytes
independently. The configured malware check applies to scoped and
authorized historical reads.

Provide either a repository with `forTenant` or an `artifactsForTenant`
factory in the trusted document source. Hosted document profiles require
one of these. A custom repository must signal an absent original with
`ConfidentialArtifactMissingError` for the historical compatibility
path. Storage and authentication failures stop the read.

Historical uploads can still be read when the exact tenant's uploaded
invoice entry authorizes the version. A trusted source may also supply
`authorizeLegacyOriginal(owner, artifactId)` for older records backed
by an independently verified tenant binding. The organization reference
alone grants no historical access. When a new invoice was written to
tenant-scoped storage, a missing artifact cannot fall back to an older
object. Review historical originals without verified tenant bindings
before extending access to them.

### Document recovery check

Run the recovery test with Firebase CLI and its supported Java runtime.
The test reserves private loopback ports and uses a new demo project. It
exports Firestore, stops the original emulator, and imports the snapshot
into a fresh emulator. The temporary snapshot and local keys are removed
at exit.

```bash
npm run build
NODE_ENV=test node --test test/firestore-document-backup.restore.mjs
```

The test files two synthetic invoice pairs and records access for one
accounting installation. It exports a snapshot, withdraws one pair and
revokes an accounting token, then exports a second snapshot. An
independent restore of the second snapshot preserves the withdrawals.
It recovers the retained PDF and XML byte for byte and refuses access
through a different installation. The owner can still recover both
pairs. The files from both exports keep original contents and bearer credentials
out of plaintext. The restored service returns a generic unavailable
response if the operator supplies the wrong protection key.

The older snapshot is restored with the Gateway closed. The test reads
back the affected grant IDs, their organization scope and the original
versions, then reapplies the exact live decisions recorded outside the
backup. It uses the protected disclosure and token admission repositories
and checks the persisted withdrawal after each replay. A second replay
keeps the same outcome. Only then does the replacement Gateway open.
It confirms the same exact owner and accounting readback and denies both
withdrawn grants and the revoked token.
The isolated Firestore recovery run is recorded under `261228-utc-033011`.

Run `261228-utc-043756` included a 2 MiB PDF delivered through the
supplier SDK and two independently admitted supplier tokens. The newer
snapshot already contained the supplier withdrawal. In the older
snapshot the recovery operator checked the admitted sender before
replaying the independently retained withdrawal twice. Both replacement
Gateways refused new deliveries from the revoked token. The separately
admitted supplier token recovered the exact original delivery receipt.
The buyer and authorized accountant downloaded the retained original
byte for byte.

The recovery trial also files the four originals through the normal
upload or verified supplier routes with one shared account quota. Each
restored snapshot retains the reservations. A retry of an already
indexed original leaves the remaining capacity available. The owner
can fill the last slot and recover that exact new file. Requests that
would exceed the remaining bytes or file count are refused before
their originals become readable. The test restores quota state and
originals from the same Firestore snapshot. If a deployment stores
originals separately, reconcile its authoritative storage inventory
with the restored reservations before reopening uploads.

For a deployment, obtain the complete intervening authority decisions
from independently retained records and reconcile them before serving
the restored index. Unresolved decisions leave the restored service
private. Apply the scope and exact-version checks to the record being
changed, and confirm with an authorized read and an expected denial
after reopening. The emulator run covers uploaded originals, direct
accounting grants, supplier receipts and recipient and supplier token revocation. Deployed key custody,
backup and object stores, standing rules and current linked providers
still need environment acceptance.
[Firestore emulator export and import](https://firebase.google.com/docs/emulator-suite/connect_firestore#import_and_export_data)

### Organization signing keys and commercial signature evidence

The isolated local Fabric trials exercised `organization-sc`,
`cryptographickey-sc` and `subjectkeybinding-sc` on `identity-apac`,
`identity-cn` and `identity-wsa`. In each channel the enrolled synthetic
client confirmed the commits and read the organization, the public key
thumbprint and metadata and the binding to the organization, purpose and
DID verification method. The verification method supplies the public key.
Reads by the other peer organization were denied. Regional Test Network
acceptance must repeat the writes and readbacks using the deployed Gateway
identities and the configured organization signing keys.
[Local Fabric transaction evidence](https://github.com/antifraudservices/antifraud-fabric/blob/main/README.md#organization-key-registration-in-the-local-fabric-trial)

The Antifraud invoice issuer policy uses a protected trust index. It checks
the verified issuer and the enrolled public key against the stored key
thumbprint. The encrypted proof repository stores one signed invoice manifest
that identifies the SHA3-384 digests of the exact PDF and UBL. The proof is
issued for that manifest, with the receipt linked separately to the invoice.

The contract manager stores a detached signature for each authorized signer
in the protected agreement proof repository. Each row binds the signer
and the signing key thumbprint to the agreement manifest version and
records the server receipt time. Independent signers sign the same
manifest. For ordered signing the countersignature binds the manifest
digest and the digest of the preceding proof. A detached signature can
accompany a verifiable credential when that profile calls for one.
The stored contract proofs are detached signatures under the agreement
profile. The two QR labels carry the applicable proof for offline
verification with the exact file, manifest and trusted key material.

A commercial Fabric profile remains a separate implementation and
acceptance item. Its minimal write would bind one document or manifest
version to the digest of each proof, a governed signer/key reference and
the preceding proof digest where order applies. An approved ledger profile
and historical key status or trusted time evidence would be needed for a
claim that a key was valid when the document was signed. A server receipt
time and a current key status alone do not establish that claim.

#### Commercial chaincode probes on local Fabric

On 30 December 2026 an isolated local peer committed a synthetic regional
role licence through `rolelicense-sc` on `identity-na`, using the shared
SOS role-licence identifier. The exact readback matched the approved policy.
Replaying the request returned the same active licence without adding a
second write to its history.

In the same isolated network, a synthetic ML-DSA-65 issuer signed a byte
manifest containing separate PDF and XML fixture hashes. The probe verified
the detached proof and rejected verification against changed manifest bytes.
`artifact-sc` accepted the resulting commitment on a local-only
`invoice-services-na` channel. The peer returned the two fixture hashes,
manifest version, proof hash and a synthetic key reference without the
originals or signature bytes. The duplicate create was denied, the history
matched the exact write, and an identity from outside the channel was
denied access.

| Chaincode | Local channel | Block | Validated transaction |
| --- | --- | ---: | --- |
| `rolelicense-sc` | `identity-na` | 6 | `681b2d2e1fc7416651414c00228149705551c201694da5225b41db85426df7ae` |
| `artifact-sc` | `invoice-services-na` | 3 | `533eca9cb220bf08c3d9994272238781ee003b3f5775b744c8428d8a10a88f54` |

The probe submitted directly using a synthetic Fabric client. A release
profile must bind the valid proof to the current organization and key,
restrict which actors can create or change commitments, and connect that
operation to idempotent Gateway issuance and readback. The isolated channel
and XML fixture supply chaincode and proof-binding evidence. UBL and the
real purchase flow have their own acceptance evidence.

### Where the acceptance writes land

| Boundary | Committed or persisted in the local evidence |
| --- | --- |
| Regional organization identity | `organization-sc` committed one synthetic organization credential in `identity-apac` for Japan, `identity-cn` for mainland China and `identity-wsa` for India. The isolated mainland China profile admitted a different peer organization and denied writes from the other region. [Regional Fabric evidence](https://github.com/antifraudservices/antifraud-fabric/blob/main/README.md#separate-mainland-china-membership-in-the-local-fabric-trial) |
| Global personal identity | `identity-global` committed a minimized identity evidence anchor with opaque subject, evidence, authorization and proof references. |
| Qualification evidence | `qualification-education-na` committed evidence creation, issuer confirmation and revocation for the North American qualification scenario. |
| Antifraud invoices and receipts | The local test recovered the exact PDF, UBL, issuer proof and payment receipt from the authorized confidential document index. Commercial Fabric anchoring remains subject to separate approval and acceptance. |
| Human and animal care | The health data space owns the clinical records. The emergency journey used an isolated SOS Gateway and a synthetic enrolled payer and EHR. The regional Fabric proof covers organization identity. |

### Cumulative clean checkout and local network

The cumulative local candidate built both portals from archived Git
checkouts with clean installs and immutable package candidates. The
package bytes were checked in each consumer. The document Gateway
repeated the ERPNext browser flow with an audited Firestore runtime
lockfile. The accounting connection discovered the exact invoice pair,
and the same connection lost access after the buyer withdrew the rule.

A separate local-network run started an isolated Fabric 2.5.7 peer
and orderer with synthetic enrollment. The SDK and Gateway routed an
employer's qualification evidence to the addressed issuer. An unrelated
organization could neither read the evidence nor decide its status.
The issuer confirmed it and the Gateway required the exact verified
ML-DSA-65 proof before binding the qualification to a wallet offer.
The issuer then revoked it, and the Gateway denied new bindings and
readback of the existing binding even while the synthetic issuer proof
remained available. The local Fabric contract rejected reconfirmation.
Run `261228-utc-150351` repeated this gate in clean archived checkouts
with the exact data and SDK package candidates. Authoritative readback
matched the three qualification transactions and one global identity
transaction against the orderer blocks.

The repeat on 30 December 2026 used the exact registry package
`antifraud-sdk-node-ts@0.14.0`. All 174 Gateway tests passed before the
local-network run. The peer and orderer confirmed the qualification create,
confirmation and revocation in blocks 3, 4 and 5, and the identity evidence
anchor in block 3 on `identity-global`. All four had validation code 0.
Two independent Firestore emulator clients also submitted a concurrent
revocation against the Demo adapter. One committed, and a new adapter
read the revoked state and rejected reconfirmation.

This tests qualification eligibility for an offer. The cross-product
wallet acquisition and employment history demonstration remain in SP-17.
Commercial invoices use the configured confidential document adapter and
were verified independently through ERPNext.

On 2 January 2027 UTC the Gateway and both Antifraud portals verified a
clean installation of the published Node SDK 0.16.1. The Gateway passed
207 local tests. The isolated Fabric run with that pin committed three
qualification lifecycle transactions in `qualification-education-na`
and one identity anchor in `identity-global`. The peer and orderer agreed
on all four transaction identifiers and the peer reported validation
code 0. This exercise uses synthetic enrollment. Independent deployed
identities and authenticated Test Network readback remain open.

#### Repeat the isolated Fabric gate

Use Node.js 26, Python 3 with PyYAML, and a local Fabric samples checkout
with Fabric 2.5 binaries in `bin` and the sample CCAAS builder. Install the
Gateway dependencies and the dependencies in both Antifraud Fabric
chaincode packages before running this command from the Gateway checkout.

```bash
python3 scripts/prove-isolated-fabric.py \
  --fabric-samples /path/to/fabric-samples \
  --fabric-source ../antifraud-fabric \
  --evidence /path/to/new-local-fabric-evidence.json
```

This creates a disposable one-peer, one-orderer network with synthetic
MSPs and loopback-only listeners. The normal local-network test records the
qualification, confirmation and revocation in the North American channel
and an identity anchor in the global channel. It reads the committed state
from the peer. The launcher matches every Gateway transaction ID to the
orderer's channel and block. It then fetches the same block from the peer
and requires the same transactions with validation code 0. The optional
evidence file contains the channel, transaction ID, block number and peer
validation code. The processes, enrollment keys and ledger files are
removed at exit. [Fabric block delivery](https://github.com/hyperledger/fabric/blob/v2.5.7/internal/peer/channel/fetch.go) · [Fabric block metadata](https://github.com/hyperledger/fabric-protos/blob/main/common/common.proto)

The 2026-12-29 isolated run returned these synthetic transactions. All four
had validation code 0 on the peer and matched the orderer's blocks.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `d51778d6abe790795b9388f493d43c80745b66620012a199fd7061c81141b476` |
| `qualification-education-na` | 4 | `5f290ff17b85a0681ca5e3e7dd7e47daf1c442f82754cd6401e8dbe21ec7b570` |
| `qualification-education-na` | 5 | `9c6b5cb9a85a9e33250174a2e085585ee1129a4490a0b772cac7cdeed5c8431c` |
| `identity-global` | 3 | `57438b2b965791df2b00d2f4b0d75d2a39e0915a967541ab986bf6f9979cb7fd` |

The follow-up with the packed section-upload SDK candidate from
`cb6b945` repeated the real local Fabric qualification lifecycle and
global identity anchor. The verifier found each write in the orderer
block and in the corresponding peer block, with validation code 0.
This local evidence is for the qualification and identity contracts.
The browser upload itself used protected Firestore storage.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `fe711078b02826df6a9be323b1e5a6d777541b20a41e377c53242a6f8c7731d3` |
| `qualification-education-na` | 4 | `5d2522a19a0ab8852f60184faf61e6f6372afd39299bab1358fd349645109782` |
| `qualification-education-na` | 5 | `d60d857d147835f3a3e2071d6aff30ed84425b6fe75b1409efc07204682fad45` |
| `identity-global` | 3 | `27dd405be15504438c8c528bc6c26a12d02309d6343a150afdce0ce77e58d50d` |

Run `261229-utc-235500` repeated the local qualification and identity gate
with the packed Node SDK candidate from `f468431` used in both invoice portals.
The Gateway read the committed state through its enrolled local identity,
and the verifier matched every transaction to both peer and orderer blocks
with validation code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `9956a75467f94a6cbae041e900ba9ad24ecc22bd366ce283eeaae4c391965a56` |
| `qualification-education-na` | 4 | `3f8655ebd1c6ebaed2ac18b2ee49489774ecf6e04cce70ff2780b938ac1ee41b` |
| `qualification-education-na` | 5 | `89ab032e4d78e9514e28828fbb9623a38d4261cbe7c51ceaad2f8259c0324dbd` |
| `identity-global` | 3 | `327d8dc00d394f2aefc5086f00d0131d4d097b58608e93a35a5205c1253f8d7b` |

Run `261230-utc-001654` used the packed SDK candidate `00f9a0d` from
the manual invoice browser test. The isolated Fabric network returned each
qualification and global identity write through the enrolled Gateway. Each
transaction matched the peer and orderer blocks with validation code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `1ee1edbc0883fc2d04587b8430d826614dd7484b87e14376e2450eb06aa2be51` |
| `qualification-education-na` | 4 | `ccd853ca778652b8e45205a736bc7354ba7148519510d86fe575ecbbdf9544a3` |
| `qualification-education-na` | 5 | `1d08e44aa3cbea060153ef3da4a18ae0cf98f7489b67531d7b8fb7fc5ac8ac68` |
| `identity-global` | 3 | `9e708d4eeeb3a75aa550014337613d01a2ec35e2f658437a4da515bee54c1c6d` |

Run `261230-utc-002350` used packed SDK candidate `e17ff15` from the
registered indexed-original browser test. The local Gateway used an enrolled
Fabric identity and read back all four writes. The verifier matched the
transactions and validation codes in the peer and orderer blocks.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `32180f554e0702e65ff4e9ecf9d08f661879122ea125930283878b68440f2a86` |
| `qualification-education-na` | 4 | `8c1476c4219e6fa4297dbe20be4ac8ad94feb6ba7b8c31b1aaf237e2ae7575ff` |
| `qualification-education-na` | 5 | `29759beec971ed238ad0292cdcfca5e8cf47eb594734001fc1d1a3d5e307f7b8` |
| `identity-global` | 3 | `1770919b079a6ce152775619f739275c47c1ef263cb83fd2cc0ed7239524aaac` |

Run `261230-utc-003529` replayed the local qualification and identity
journeys with the packed SDK candidate `e2cd5fd` used for provider linking.
The enrolled Gateway read back four writes. The verifier matched all four
transactions against the peer and orderer blocks with validation code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `e871343bf3c168970fa9018d0a7b2ba6736c5422fc9e23fd5f75cdd18435c102` |
| `qualification-education-na` | 4 | `6edb689a2a17eacdba384f2130ebb1b9191a4c55ba80a193989343893f8d0fef` |
| `qualification-education-na` | 5 | `15ca98513e3d44091cd35a5484d2528db61f2fd91a7348fe532e5850ef456d28` |
| `identity-global` | 3 | `fa7395e145572d3db2ccc0a9b2b6d3bcae3510c4e398111e54263bbe019f1b8e` |

Run `261230-utc-005552` used packed SDK candidate `8fd13ef` for exact invoice
grant management. The local Fabric repetition covered the existing
qualification and identity paths. The enrolled Gateway read back all four
writes. Peer and orderer blocks agreed on the transaction IDs and validation
code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `1e1c78632c0035de31075cc9a4624f91cc5a19dcb48576d58348352778a3db98` |
| `qualification-education-na` | 4 | `2b4a9e84a2f8447b5f70319fa7697c931d3515a9fed621c4688494a46a37e6ad` |
| `qualification-education-na` | 5 | `aac4cc3acd524972a54abc8f4a5c217f3eccf93f16000ad04f8c8d65697f7df0` |
| `identity-global` | 3 | `645f2d74e8a5ff027ed0675455315ef9a56746094ce0eebe6237344ee77c62dc` |

Run `261230-utc-012218` repeated local qualification and global identity with the
packed SDK candidate used by both printable annex buttons. The enrolled
Gateway read all four writes back and the verifier matched both peer and
orderer blocks with validation code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `5957fe21f8761090e82acdc2aefaa10f1742682949726b1c3cabc368479e9b39` |
| `qualification-education-na` | 4 | `c6ec19b92c43a4ade12f1f4a5c0ac95527356fa05e98e99abca5641fd061448e` |
| `qualification-education-na` | 5 | `1e9d812f0c32e01a8f06cf09728e3fda8190b8aaddb73e78e52ed9465c4811af` |
| `identity-global` | 3 | `dd36310140a3ef9095e4ce0c02b9993fb2f4c1087f87c3af4d752881ed075654` |

Run `261230-utc-014449` repeated the local qualification and global identity gate
with the packed SDK candidate used for encrypted offline package downloads.
The enrolled Gateway read all four transactions back and peer and orderer
blocks agreed on the transaction IDs and validation code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `2fcfbc6aac65ad3a2cfbc5d56c174d1b0731068b68139f8c559b53d96e23b042` |
| `qualification-education-na` | 4 | `32f0275b51b6c06632438fb71af1e259f8c7a8a90c3c2b76f53650c12810a8d7` |
| `qualification-education-na` | 5 | `c628c9b9a02069398ca9e3fa8f5567e8936e9ba3886fdbffa54924b7cc398a77` |
| `identity-global` | 3 | `d9b924c123f2777d2ae6f960ce047425d839b30b75801eb297d5c1e188de3296` |

Run `261230-utc-015329` replayed qualification and global identity with the
SDK candidate that increased encrypted offline slice size. The enrolled
Gateway read back all four transactions. The verifier matched the peer and
orderer blocks with validation code 0.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `7d8adeba7e8dbc795472e23f9b8af24a6911d0580d7213e3e6851090730777e3` |
| `qualification-education-na` | 4 | `afaa89febcd516479c0a9b7fc6c8b074f8285db911c48b3e5e8afabea4da8348` |
| `qualification-education-na` | 5 | `bcb92b5c8013793ad6e029e86d66f51c5a71072457db281225d2828828a3cab7` |
| `identity-global` | 3 | `b6ce5f457c2668fb60ab2fcc43e6a29cbe7eaaf6059fb8522ee69d250d7f14fb` |

Run `261230-utc-015907` repeated the ledger gate with published Antifraud Node SDK
`0.13.0` from `2d8edc0`. The enrolled Gateway read back all four writes.
The verifier matched their IDs and validation code 0 in the peer and
orderer blocks.

| Channel | Block | Committed transaction ID |
| --- | ---: | --- |
| `qualification-education-na` | 3 | `863a50f6b3919502d0f9ce68fb02dbe0ec7881f1749facfcadaded9591a5430a` |
| `qualification-education-na` | 4 | `5ea50a6b683c798107d783f3d26f5ef245cdcf5102cd517150aa83e04c01927d` |
| `qualification-education-na` | 5 | `b43ee0c34d536607a12c5dfc625af0cfa7738a583cd9f13c3a6ba11861b132e0` |
| `identity-global` | 3 | `179f78edda1d7d9cfd19b765a95252eb2a6850c0cac7c991a3239c142ace9eca` |

The three Antifraud consumers pin the registry artifact at SDK
`0.13.0`. The lockfile integrity matched the registry in the Gateway,
Personal and Professional. The local paid-license browser run recovered
the originals, printable annex and companion package through the configured
Gateway and read back the same ERPNext draft on retry. The synthetic
emergency browsers also completed with the published SDK, including the
patient's encrypted withdrawal of the clinic's access to the indexed copy
and the independent settlement authorization.

This evidence covers the local qualification and global identity adapters.
Deployed Gateway identities, independent regional peer membership, and
commercial invoice verification have separate acceptance gates.


### Configured document sections

The configured Personal profile used a reviewed synthetic agreements
catalog in the SOS PostgreSQL Vault. The published Antifraud Node SDK
used encrypted POST for catalog listing, upload and exact-version reads.
Reopening the Gateway returned the same uploaded and linked originals.
The link required the exact provider admission. Withdrawing it denied
the linked original. Withdrawing the approved catalog denied the remaining
section original while preserving the recorded version. The separately
configured Professional profile could not recover the Personal catalog.
The direct Firestore section index stayed empty. These checks exercise the
normal source composition locally. Test Network needs the approved catalog
revision and current approval authority for each deployed profile.

### OVH Test Network inventory

On 31 December 2026 UTC, the OVH Kubernetes API listed the dedicated
service accounts for Antifraud Personal and Professional in their respective
document namespaces. Neither namespace contained a Deployment, Service,
Job or Secret. The older `antifraud-beta` Gateway was running in a different
namespace and does not establish acceptance of either document profile.

The Fabric peers `peer0-0`, `peer0-public-0` and `peer1-private-0` in
`staging-fabric-v3` each returned `identity-global`, `identity-na` and
`identity-eu` in `peer channel list`. None of those three peers reported
`identity-apac`, `identity-cn` or `identity-wsa`. This is a peer membership
inventory. It provides no transaction, endorsement or Gateway readback
evidence for the acceptance journeys.

After the affected local gates, provision the independently approved
enrollments and registry access described in the
[OVH deployment guide](../deploy/test-network/README.md). Obtain the
approved regional membership and channel configuration, including the
distinct mainland China membership. For each tested deployment, use its
own enrolled identity to record the committed transaction and confirm
authoritative readback from the expected channel.


#### PostgreSQL prerequisite acceptance

Later on 31 December 2026 UTC, both OVH Antifraud namespaces gained
independent internal PostgreSQL 17.12 services on retained storage. The
authenticated database readiness change at `fc1b564` rolled each StatefulSet
independently. Each replacement pod read back a record committed before
the rollout from the same volume. The probes removed the records.

A short-lived probe in each profile used its namespace's mounted runtime
password and CA to connect to the exact Service DNS name with verified
TLS 1.3. Each confirmed the non-superuser role, committed a synthetic
write, read it back in a separate connection and removed it. Plaintext,
the bootstrap login over the network and the opposite namespace's
database were denied. The probe Jobs were removed. These checks cover the
database prerequisite. The private document authority, Gateway image,
registered access and deployed Fabric writes remain release gates.


The SOS PostgreSQL Vault adapter merged at `c2dc064c` opened both OVH
prerequisite databases through authenticated operator port forwards. The
probe used each namespace's own password file and private CA. The pool
verified TLS 1.3 and the exact service hostname, rejected a different
hostname and the other profile's CA, and read back a committed Vault
record from a fresh pool. The synthetic schemas were removed. The same
adapter passed a local run against the pinned PostgreSQL image first.
This verifies the adapter against the deployed databases. The issuing
and reading Gateway workloads still require their registered authority
and authenticated end-to-end acceptance.


The local document Gateway subsequently loaded its private test authority
through the configured module path. Both profiles used the shared SOS
Vault opener merged at `e677360a`, with separate PostgreSQL connections
and their named Firestore databases. The Antifraud SDK job, section,
invoice, settlement and accounting checks passed across reopening and
withdrawal. A separate startup test verified that an invalid storage
profile allocates no Vault and a failed assembly closes its opened Vault.
The test authority supplies synthetic approved records. Deployed trust
and custody are separate inputs.


#### Independent Fabric signing identity preflight

On 31 December 2026 UTC, a read-only OVH probe inspected each intended
workload and verified the effective key against its active X.509
certificate inside the enrolled Gateway process environment. The Fabric
attribution checker at `1f43883` rejected the five-workload inventory:

| Intended Gateway | Observed result |
| --- | --- |
| SOS Chain Professional | Authenticated channel metadata reads on `identity-global`, `identity-na` and `identity-eu`. Its certificate and signing public key match those of the human index. |
| Foundation UNID human index | The same three authenticated reads and the same signing identity as SOS Chain Professional. |
| Foundation UNID animal index | Fabric is disabled in the observed animal Gateway. |
| Antifraud Professional | The document Gateway is absent from its database-ready namespace. |
| Antifraud Personal | The document Gateway is absent from its database-ready namespace. |

The two active Fabric signers did not return authenticated channel
metadata for `identity-latam`, `identity-africa`, `identity-apac`,
`identity-cn` or `identity-wsa`. The check issued no writes and
changed no memberships. Renewing a certificate on a reused key cannot
satisfy the independent identity gate. After approved enrollment,
verify each new creator against a committed transaction and exact
readback from the expected channel.

On 31 December 2026 UTC, the OVH read-only admission rehearsal checked the
exact PostgreSQL password and CA mount keys in both Antifraud document
namespaces. All four checks confirmed a nonempty key without returning
credentials. Both revised manifests passed Kubernetes server dry run. Each
namespace still lacked its registry and test enrollment Secrets. The Gateway
image reference was a deliberate placeholder for admission. This rehearsal
did not deploy either Gateway or exercise a Fabric transaction.

The subsequent keyless registry probe pulled the verified image in both
namespaces with their own short-lived credentials. The operators removed
the temporary pull Secrets after the probe. The 2 January 2027 UTC inventory
confirmed one ready PostgreSQL replica per profile. Each document namespace
still requires its enrolled Gateway authority, runtime pull credential and
separate Fabric identity before the deployed journeys can be tested.
