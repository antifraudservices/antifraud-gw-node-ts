# ERPNext as an invoice source and accounting destination

## Supplier source

A buyer may index the supplier's ERPNext PDF by selecting an approved
connection and entering the invoice reference. The supplier's copy stays
attached privately to the submitted Sales Invoice in ERPNext. The Gateway
stores the exact-version reference and uses the linked-document read path
whenever an authorized buyer or accounting installation requests the PDF.

The Gateway's provider resolver looks up the connection for the current
tenant and buyer organization. Configure it to resolve only the invoice
references assigned to that buyer, with the supplier's ERPNext Company,
customer, Sales Order, Delivery Note, submitted Sales Invoice, private File
and expected PDF content identifier. Resolve those bindings and the
read-only ERPNext credential on the server. The invoice reference alone
does not authorize an ERPNext lookup. Use
`createFirestoreLinkedProviderAdmissions` in the trusted enrollment module
to assign the exact tenant, organization, optional section, connection and
document reference. Store the opaque reader reference, which selects a
versioned server-owned connection and invoice binding. Keep ERP credentials
in the installation credential store. The admissions writer begins with a
null expected revision, requires the current revision for updates, and
withdraws by setting the reader reference to null. A stale writer gets no
result and must reconcile against the latest enrollment decision.

The deployment module loaded through `ANTIFRAUD_DOCUMENT_SOURCE_MODULE`
returns `linkedProviderAuthority` with `repository`, `admissions` and
`openReader(selection, readerReference)`. Use the protected linked
document repository, pass the admissions reader and resolve each approved
reader using the current installation configuration. The configured
Gateway uses this authority for linking, invoice verification and disclosed
downloads. Supply one authority. Existing deployments can continue to
supply a preconfigured `linkedDocuments` manager.

The Gateway queries the exact assignment again after the ERP read, before
returning any bytes. On reauthorization use the current withdrawn
revision. A new one is generated automatically. Reuse the Node SDK's
`createErpNextDeliveryEvidenceReader` and `readSalesInvoice` to read and
check those records. Return the verified PDF as a linked original. Return
an unavailable result when the connection or assignment is withdrawn,
the invoice is cancelled or the exact PDF can no longer be read.

The source credential reads supplier records. A separately authorized
installation reads the disclosed invoice from Antifraud and uses its
own ERPNext credential at the accounting destination. Withdrawing the
disclosure prevents another retrieval from the source. A completed
destination draft and its private attachments follow the destination's
retention rules.

## Accounting destination

Run this adapter after the accounting client has used the Gateway and the
Antifraud Node SDK to discover both authorized invoice representations,
verify them under the same manifest version, apply the required delivery or
service acceptance policy, and retrieve the exact originals. Use the
projection and source organization returned by `readDisclosedInvoiceForDraft`.
The accounting worker selects its trusted installation profile for that
source organization. The adapter runs under the accounting
worker's existing, limited ERPNext credentials.

### Run the connector

Run `gudi_erpnext_worker.mjs` with the approved Node SDK and Python 3.
Supply the Gateway accounting
bearer in `ANTIFRAUD_ACCOUNTING_BEARER` and the dedicated ERPNext API
credential in `ERPNEXT_ACCOUNTING_CREDENTIAL` from the worker's server-side
credential store. Use a trusted JSON configuration with `gatewayOrigin`,
`erpnextOrigin` and `profile` set to the installation mapping below.

For the required encrypted Antifraud Communications, set
`ANTIFRAUD_ACCOUNTING_COMMUNICATION_MODULE` to the absolute path of the
installation's trusted Node module. It must export
`openRegisteredInvoiceCommunication()` and return the existing registered
`seal` and `openVerifiedReply` operations. The worker authenticates with
its installation-scoped token and uses the delegated SDK for discovery,
proof and exact PDF, UBL and checkout receipt retrieval. The Gateway
requires its corresponding registered disclosure enrollment. Missing custody,
an invalid custody module or an older SDK stops the worker before it sends
a Gateway or ERPNext request.
Set `erpnextCaFile` when the installation uses a private CA.

```bash
node examples/erpnext/gudi_erpnext_worker.mjs /path/to/installation.json
node examples/erpnext/gudi_erpnext_worker.mjs /path/to/installation.json <verified-manifest-version>
```

With only the configuration argument, the worker discovers current
verified invoice pairs for the installation's approved source
organization. It processes them sequentially and returns counts of
confirmed and unconfirmed drafts without including document references.
A run with no eligible invoices returns zero for both counts. If a
pair cannot be confirmed, the worker continues with the other pairs
and exits nonzero after reporting the counts. Use the optional exact
manifest version to reconcile an individual invoice and receive its
ERPNext draft reference. Every readback must match the selected source
organization and manifest version.

Each import rechecks both grants, the supplier proof, the required
acceptance and the exact original bytes immediately before each ERPNext
write. If access is withdrawn after a draft is created, the worker
stops before adding attachments. For an attachment write, the worker
also rechecks the source after reading the current destination draft.
An authorized retry can finish the same draft. A draft counts as confirmed after authoritative
readback of the draft and its private originals, followed by a final
authorization check at the source. Repeating a run can confirm the same
eligible drafts without creating additional copies. Withdrawing access
during readback stops confirmation even when all files already exist in
the destination.
The connector leaves drafts unpaid. Existing destination copies follow
the destination's access and retention rules.

A sandbox licence installation can set `require_checkout_receipt` to
`true` in its trusted profile. It then reads and validates the receipt
before importing the invoice and rechecks all three originals before each
write. The worker stores the receipt as a separate private purchase invoice
attachment and confirms its exact bytes on readback. A missing or withdrawn
receipt stops the import. The accounting workflow still creates a draft
and leaves payment reconciliation separate.

The SDK installed for this command must export
`discoverDisclosedInvoicePairs` and `readDisclosedInvoiceForDraft`.
The product candidate provides these calls. The pinned release must
include them before enabling this worker in the deployed installation. A
checkout installation also needs `readDisclosedCheckoutReceipt`.

### Check the configured destination before a sandbox purchase

Run the same worker with `--check-destination` after the private JSON
configuration path and supply the ERPNext credential through the existing
private environment. It makes a bounded authenticated read of the two
import-key fields and the invoice manifest field from Purchase Invoice and
File over the configured origin. The result is one readiness boolean. It
does not require an Antifraud bearer, return records or write to ERPNext.
Check the database uniqueness constraints separately during installation.
On 1 January 2027 UTC the local sandbox accepted the fields under the
registered worker credential and denied an invalid credential. Read-only
database metadata confirmed a single-column unique index for each import
key. The invoice import and authoritative readback remain the acceptance
checks for accounting writes.

## Destination fields

Provision the following optional Data custom fields in the destination
ERPNext installation. Apply the stated database uniqueness to the fields
used for lookups. Leave them empty on unrelated manual and legacy records.

| DocType | Fieldname | Unique | Purpose |
| --- | --- | --- | --- |
| Purchase Invoice | `custom_gudi_import_key` | Yes | Stable reference for Company, Supplier and supplier bill number |
| Purchase Invoice | `custom_gudi_manifest` | No | First accepted, verified invoice manifest version |
| File | `custom_gudi_attachment_key` | Yes | Exact destination invoice and each authorized representation |

Use No Copy for each field and restrict who can change them. The site
operator must confirm that the constraints actually exist in the database
before enabling concurrent imports. Reconcile an existing unbound supplier
bill through the accounting workflow before connecting it to an index
record. The connector halts on multiple matches and preserves finalized
invoices.

## Installation mapping

Store the profile in the accounting worker's server-side configuration,
separately from ERPNext API credentials. The source organization owns the
index from which the invoice was disclosed. The company is the buyer's
accounting record at the destination. Keep a separate profile for each
source organization and ERPNext installation pairing.

```json
{
  "source_organization_reference": "org:buyer",
  "company": "Example Buyer",
  "payable_accounts": {"CAD": "Payables CAD - EB"},
  "tax_accounts": [{"scheme": "GST", "category": "standard", "account_head": "Input Tax - EB"}],
  "suppliers": [{
    "scheme": "example-registry",
    "id": "supplier-123",
    "supplier": "Example Supplier",
    "items": [{
      "id": "PRO-LICENCE",
      "unit": "C62",
      "item_code": "Professional Licence",
      "uom": "Nos",
      "expense_account": "Licences - EB",
      "cost_center": "Operations - EB"
    }]
  }]
}
```

Set `scheme` to `null` only for an explicitly approved identifier with no
scheme. The supplier identifier and scheme must match one entry, and every
line must match one item and unit within that supplier. Optional ERPNext
settings `uom`, `expense_account` and `cost_center` fix the corresponding
destination values when supplied. The worker preserves an explicit due
date and leaves it for ERPNext to determine when absent. It uses the SDK's
CAD and USD profile and verifies the resulting document total and draft
lines against ERPNext.

For a declared tax, configure one `tax_accounts` entry for its exact
scheme and category. Set `account_head` and an optional `cost_center`
using the accounting installation's approved values. The worker passes
the signed amount as an ERPNext `Actual` charge that adds to the supplier
total. The worker disables ERP rounding on the imported draft, then
compares the returned totals and tax rows with the approved invoice
mapping before attaching either original. [ERPNext tax charge types](https://docs.frappe.io/erpnext/types-in-tax-template)

For ERPNext-hosted supplier invoices, supply the source connector's
`taxAccounts` mapping separately. Apply it to the Sales Invoice's approved
seller accounts. The destination buyer account mapping stays in this
installation profile. The profile continues to exclude line taxes,
withholding, inclusive pricing and other adjustments.

Establish the link between the signing organization and the UBL supplier
identifier in the Gateway. In the trusted document source module, set
`invoiceProofs.accountingSupplierIdentity.readUblSupplier` to the SDK's
`readUblInvoiceForDraft` and provide `resolveApprovedSupplier(scope,
issuerReference)` backed by the current approved supplier directory.
Use `createFirestoreAccountingSupplierAdmissions` to persist that approval.
Pass its `resolveApprovedSupplier` method to the document source. It reads
by buyer tenant, buyer organization and verified issuer, rechecks the
current identity directory, then confirms the stored revision is still
current. Return the approved `supplierId` and optional
`supplierIdScheme`. For an explicitly unschemed identity, omit the scheme.
An unknown or withdrawn association has no result. Use the same approved
supplier identifier and scheme when configuring the ERPNext profile above.

Keep the writer in the trusted enrollment service. It checks the designated
buyer's controller decision and the verified issuer's current legal
identifier before writing an approval. Its `change` method expects the
exact scope, issuer reference, identity, decision reference and current
revision. Use a null revision for the initial enrollment. Withdraw with a
null identity and the current revision. A later approval requires a new
authorized decision against the withdrawn revision. Protect the storage
prefix and keys with the existing document source custody. The source
uses only the resolver, and callers cannot change the enrollment through
an invoice or disclosure request.

With this policy enabled, the Gateway checks the identity against the
exact signed UBL original on both PDF and XML accounting checks. A
mismatch makes the invoice pair ineligible for import. The verified
issuer reference and directory record stay inside the Gateway. The policy
is optional for existing document source modules. Enable it for an
accounting installation that relies on the checked supplier identity.
The local browser runner supplies the parser from the candidate SDK.
Production configuration needs the released SDK version that exports it
and an enrolled supplier directory. This adapter prepares an unpaid
draft for review.

### ICA verification

Provide `createIcaAccountingSupplierVerifier` as the enrollment
authority's `verifySupplierIdentity` callback to use the existing ICA
domain lookup. Give it the dedicated HTTPS ICA origin, expected network
and lookup credential from the server-side credential store. Its
`resolveBinding(scope, issuerReference)` reads a trusted assignment with
the issuer's domain and DID, approved jurisdiction and sector, and the
exact UBL and ICA identifier schemes. The binding comes from the
enrollment service. An invoice cannot select the lookup origin, issuer DID,
jurisdiction or sector.

The adapter sends the exact supplier number from the approval to ICA,
using the configured registry scheme. ICA must return a current result
for the same identifier, domain, jurisdiction, sector, DID and network.
An unknown or inactive legal record, different organization, expired
response or unavailable service prevents accounting verification. The
adapter also confirms that the approved binding stays current through the
lookup. The ICA Test Network lookup uses its dedicated service credential and
authoritative provider. Confirm both in the target environment before
admitting real suppliers.

## Calls

Pass `import_invoice_draft` a transport restricted to the configured ERPNext
installation, a method to read a private attachment from that same
installation, the mapped draft payload, the verified manifest version and
the exact PDF bytes. Supply `expected_payable` as a keyword argument using
the decimal amount parsed from the verified invoice. Supply the exact
authorized and verified UBL XML as the optional `ubl` keyword argument
when the destination retains both representations. The result keeps the
existing PDF in `file` and returns the XML in `ubl_file` when supplied.

Use `ErpNextAccountingTransport` from `gudi_erpnext_transport.py` for
this example. Create it with the installation's HTTPS origin and its
dedicated API key and secret in `key:secret` form, loaded from the
server-side credential store. Supply `transport.request` and
`transport.read_private` to the importer. The transport admits Purchase
Invoice and File resource calls and exact private attachment paths.
It checks the HTTPS certificate and hostname and requires TLS 1.2 or
higher. The transport uses Python's default trust store unless the
installation supplies `ca_file` with an approved private CA bundle. When
supplied, that bundle defines the trusted authorities for this ERPNext
connection. The transport ignores environment proxy settings and refuses
redirects. It applies a
socket timeout and separate JSON and PDF response size limits. API
failure responses expose the status and, for duplicate recovery, an
approved error category. Use `allow_loopback_http=True` for explicitly
configured local tests on a numeric loopback address.

With the SDK result and installation profile in memory, prepare and import
the draft:

```python
from gudi_erpnext_import import import_invoice_draft
from gudi_erpnext_mapping import map_erpnext_invoice_draft
from gudi_erpnext_transport import ErpNextAccountingTransport

approved_bill = map_erpnext_invoice_draft(profile, verified_source_organization, verified_invoice)
transport = ErpNextAccountingTransport(erpnext_origin, accounting_credential)
result = import_invoice_draft(
    transport.request,
    transport.read_private,
    approved_bill,
    verified_manifest_version,
    exact_pdf_bytes,
    expected_payable=verified_invoice["payableAmount"],
    ubl=exact_ubl_bytes,
)
```

Pass the approved accounting mapping for a new draft. The importer
takes a snapshot of that mapping before connecting and controls document
status, payment flags and ERP record identity itself. It verifies both
draft status and the payment flag again before attaching originals or
recovering an earlier import. An operator uses their existing ERPNext
workflow for finalization and payment. [ERPNext purchase invoice](https://docs.frappe.io/erpnext/purchase-invoice)
and [Frappe document status](https://docs.frappe.io/framework/doctypes/docstatus).

The connector must recheck current source grants before each import attempt.
Already imported copies follow ERPNext's access and retention rules. Revoke
future source access at the Gateway when the owner withdraws the grant.

Two simultaneous requests may both read an empty result. The destination
unique constraint chooses the winner. The other worker reads the winning
record and checks its verified manifest, destination scope, approved
commercial mapping and exact bytes for each private original. The PDF
and UBL have distinct stable attachment keys, so a retry can add the XML
to a draft that already has the PDF. The adapter compares the
payable amount with the ERP-calculated total, checks mapped line codes,
quantities, rates, accounts and any supplied tax rows, and rechecks the
draft before attaching the PDF and before returning success. ERPNext
chooses its own posting date unless the mapping explicitly fixes it.

With the date-aware Node SDK candidate, the UBL projection also carries
declared invoice periods and actual delivery dates at header and line
level. These remain evidence in the exact UBL attachment. The default
draft mapping uses `IssueDate` as `bill_date` and uses `DueDate` when
declared. A delivery date or period does not drive the bill date,
posting date or the contract eligibility decision.

A changed or incorrectly calculated draft needs reconciliation. If a
draft was already created, it stays in ERPNext for that review. A retry can recover a committed draft if the preceding
attempt stopped after the draft or either attachment. Finalize the draft through
the buyer's existing accounting workflow.

Run the destination readback regression tests from the Gateway checkout.
The TLS test uses the OpenSSL command line to generate a short-lived test CA.

```bash
python3 -B -m unittest discover -s examples/erpnext -v
```

- [ERPNext purchase invoice fields](https://docs.frappe.io/erpnext/purchase-invoice)
- [ERPNext integration guide](https://docs.frappe.io/erpnext/integrating-erpnext-with-other-applications)
- [Frappe database uniqueness](https://docs.frappe.io/framework/user/en/api/database#frappedbadd_unique)
