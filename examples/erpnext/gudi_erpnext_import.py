"""Idempotent ERPNext destination for an already authorized and verified invoice."""
from base64 import b64encode
from hashlib import sha256
import json
from urllib.parse import urlencode, quote


def import_key(*parts):
    return sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def recover_or_create(request, resource, filters, fields, payload, before_create):
    query = urlencode({"filters": json.dumps(filters), "fields": json.dumps(fields)})
    path = resource + "?" + query

    def read_one():
        status, response = request(path)
        if status != 200 or not isinstance(response.get("data"), list) or len(response["data"]) > 1:
            raise RuntimeError("ERPNext could not confirm unique destination readback.")
        return response["data"][0] if response["data"] else None

    existing = read_one()
    if existing:
        return existing
    before_create()
    status, response = request(resource, "POST", payload)
    if status in (200, 201):
        return response["data"]
    if response.get("exc_type") not in {"UniqueValidationError", "DuplicateEntryError"}:
        raise RuntimeError(f"ERPNext rejected the destination write ({status}).")
    winner = read_one()
    if not winner:
        raise RuntimeError("ERPNext reported a collision without an authorized matching record.")
    return winner


def import_invoice_draft(request, read_private, bill, manifest_version, pdf, before_create=lambda _: None):
    key = import_key(bill["company"], bill["supplier"], bill["bill_no"])
    purchase_invoices = "/api/resource/Purchase%20Invoice"
    version_field = "custom_gudi_manifest"
    incoming = {**bill, "custom_gudi_import_key": key, version_field: manifest_version}
    supplier_scope = {field: bill[field] for field in ("company", "supplier", "bill_no")}
    query = urlencode({"filters": json.dumps(supplier_scope), "fields": '["name","custom_gudi_import_key"]'})
    lookup_status, response = request(purchase_invoices + "?" + query)
    if lookup_status != 200 or not isinstance(response.get("data"), list):
        raise RuntimeError("ERPNext could not review existing bills in the destination scope.")
    existing_bills = response["data"]
    if len(existing_bills) > 1 or any(row.get("custom_gudi_import_key") != key for row in existing_bills):
        raise RuntimeError("Existing unbound ERPNext bills require operator reconciliation.")
    saved = recover_or_create(request, purchase_invoices, {"custom_gudi_import_key": key},
                              ["name", version_field], incoming, lambda: before_create("draft"))
    status, result = request(purchase_invoices + "/" + quote(saved["name"], safe=""))
    draft = result.get("data", {})
    if status != 200 or draft.get("docstatus") != 0 or draft.get(version_field) != manifest_version:
        raise RuntimeError("A different verified invoice version or a finalized record already exists.")
    if any(draft.get(field) != bill[field] for field in ("company", "supplier", "bill_no", "currency")):
        raise RuntimeError("The ERPNext draft does not match the approved invoice mapping.")

    attachment_key = import_key(key, "invoice-pdf")
    payload = {
        "file_name": "invoice-" + key[:16] + ".pdf", "content": b64encode(pdf).decode(), "decode": 1,
        "attached_to_doctype": "Purchase Invoice", "attached_to_name": draft["name"], "is_private": 1,
        "custom_gudi_attachment_key": attachment_key,
    }
    file = recover_or_create(request, "/api/resource/File", {"custom_gudi_attachment_key": attachment_key},
                              ["name", "file_url", "is_private", "attached_to_name"],
                              payload, lambda: before_create("attachment"))
    if file["attached_to_name"] != draft["name"] or not file["is_private"] or not file["file_url"].startswith("/private/files/"):
        raise RuntimeError("A different attachment was returned by ERPNext.")
    if read_private(file["file_url"]) != pdf:
        raise RuntimeError("The ERPNext attachment did not match the exact authorized PDF.")
    return {"draft": draft, "file": file}
