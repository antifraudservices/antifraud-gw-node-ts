# ERPNext verified invoice destination

Run this adapter after the accounting client has used the Gateway and the
Antifraud Node SDK to discover both authorized invoice representations,
verify them under the same manifest version, apply the required delivery or
service acceptance policy, and retrieve the exact originals. The caller
maps the verified supplier and buyer to the approved ERPNext Supplier and
Company. It also maps the invoice lines, currency, accounts and tax policy
before preparing the draft payload. The adapter runs under the accounting
worker's existing, limited ERPNext credentials.

## Destination fields

Provision the following optional Data custom fields in the destination
ERPNext installation. Apply the stated database uniqueness to the fields
used for lookups. Leave them empty on unrelated manual and legacy records.

| DocType | Fieldname | Unique | Purpose |
| --- | --- | --- | --- |
| Purchase Invoice | `custom_gudi_import_key` | Yes | Stable reference for Company, Supplier and supplier bill number |
| Purchase Invoice | `custom_gudi_manifest` | No | First accepted, verified invoice manifest version |
| File | `custom_gudi_attachment_key` | Yes | Exact destination invoice and PDF representation |

Use No Copy for each field and restrict who can change them. The site
operator must confirm that the constraints actually exist in the database
before enabling concurrent imports. Reconcile an existing unbound supplier
bill through the accounting workflow before connecting it to an index
record. The connector halts on multiple matches and preserves finalized
invoices.

## Calls

Pass `import_invoice_draft` a transport restricted to the configured ERPNext
installation, a method to read a private attachment from that same
installation, the mapped draft payload, the verified manifest version and
the exact PDF bytes. The transport sends relative Frappe paths using the
authorized account. It enforces timeouts, bounded responses and origin
checks, and does not redirect to another host. The private reader returns
bytes only on an authorized successful response.

The connector must recheck current source grants before each import attempt.
Already imported copies follow ERPNext's access and retention rules. Revoke
future source access at the Gateway when the owner withdraws the grant.

Two simultaneous requests may both read an empty result. The destination
unique constraint chooses the winner. The other worker reads the winning
record and checks its verified manifest, destination scope and exact
private PDF bytes. A retry can recover a committed draft if the preceding
attempt stopped before uploading its attachment. Finalize the draft through
the buyer's existing accounting workflow.

- [ERPNext integration guide](https://docs.frappe.io/erpnext/integrating-erpnext-with-other-applications)
- [Frappe database uniqueness](https://docs.frappe.io/framework/user/en/api/database#frappedbadd_unique)
