"""Idempotent ERPNext destination for an already authorized and verified invoice."""
from base64 import b64encode
from decimal import Decimal, InvalidOperation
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


HEADER_FIELDS = ("company", "supplier", "bill_no", "currency", "bill_date", "due_date", "credit_to",
                 "taxes_and_charges", "apply_discount_on")
HEADER_NUMBERS = ("additional_discount_percentage", "discount_amount", "conversion_rate")
ITEM_FIELDS = ("item_code", "uom", "expense_account", "cost_center", "project", "warehouse", "item_tax_template")
ITEM_NUMBERS = ("qty", "rate", "conversion_factor", "discount_percentage", "discount_amount")
TAX_FIELDS = ("charge_type", "account_head", "category", "add_deduct_tax", "cost_center")
TAX_NUMBERS = ("rate", "tax_amount", "row_id", "included_in_print_rate")


def decimal_value(value):
    try:
        amount = Decimal(str(value))
    except InvalidOperation:
        return None
    return amount if amount.is_finite() else None


def matches_mapping(actual, approved, fields, numeric_fields):
    for field in fields:
        if field in approved and actual.get(field) != approved[field]:
            return False
    for field in numeric_fields:
        if field in approved:
            expected = decimal_value(approved[field])
            if expected is None or decimal_value(actual.get(field)) != expected:
                return False
    return True


def matches_rows(actual, approved, fields, numeric_fields):
    return isinstance(actual, list) and len(actual) == len(approved) and all(
        isinstance(row, dict) and matches_mapping(row, mapping, fields, numeric_fields)
        for row, mapping in zip(actual, approved)
    )


def import_invoice_draft(request, read_private, bill, manifest_version, pdf, before_create=lambda _: None, *,
                         expected_payable):
    payable = decimal_value(expected_payable)
    if payable is None:
        raise ValueError("The verified invoice payable amount is required.")
    items = bill.get("items")
    if not items or any(not {"item_code", "qty", "rate"}.issubset(row) for row in items):
        raise ValueError("Approved invoice items must include the item, quantity and rate.")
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
    header_fields = HEADER_FIELDS + ("posting_date",) if bill.get("set_posting_time") else HEADER_FIELDS
    saved = recover_or_create(request, purchase_invoices, {"custom_gudi_import_key": key},
                              ["name", version_field], incoming, lambda: before_create("draft"))
    def read_approved_draft():
        status, result = request(purchase_invoices + "/" + quote(saved["name"], safe=""))
        draft = result.get("data", {})
        if status != 200 or draft.get("docstatus") != 0 or draft.get(version_field) != manifest_version:
            raise RuntimeError("A different verified invoice version or a finalized record already exists.")
        rounded = decimal_value(draft.get("rounded_total"))
        if (draft.get("custom_gudi_import_key") != key
                or not matches_mapping(draft, bill, header_fields, HEADER_NUMBERS)
                or not matches_rows(draft.get("items"), items, ITEM_FIELDS, ITEM_NUMBERS)
                or ("taxes" in bill and not matches_rows(draft.get("taxes"), bill["taxes"], TAX_FIELDS, TAX_NUMBERS))
                or decimal_value(draft.get("grand_total")) != payable
                or (not draft.get("disable_rounded_total") and rounded not in {None, Decimal(0), payable})):
            raise RuntimeError("The ERPNext draft does not match the approved invoice mapping.")
        return draft

    draft = read_approved_draft()

    def before_attachment():
        before_create("attachment")
        read_approved_draft()

    attachment_key = import_key(key, "invoice-pdf")
    payload = {
        "file_name": "invoice-" + key[:16] + ".pdf", "content": b64encode(pdf).decode(), "decode": 1,
        "attached_to_doctype": "Purchase Invoice", "attached_to_name": draft["name"], "is_private": 1,
        "custom_gudi_attachment_key": attachment_key,
    }
    file = recover_or_create(request, "/api/resource/File", {"custom_gudi_attachment_key": attachment_key},
                              ["name", "file_url", "is_private", "attached_to_doctype", "attached_to_name"],
                              payload, before_attachment)
    if (file.get("attached_to_doctype") != "Purchase Invoice" or file.get("attached_to_name") != draft["name"]
            or file.get("is_private") != 1 or not file["file_url"].startswith("/private/files/")):
        raise RuntimeError("A different attachment was returned by ERPNext.")
    if read_private(file["file_url"]) != pdf:
        raise RuntimeError("The ERPNext attachment did not match the exact authorized PDF.")
    return {"draft": read_approved_draft(), "file": file}
