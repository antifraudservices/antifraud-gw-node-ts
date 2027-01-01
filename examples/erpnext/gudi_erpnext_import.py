"""Idempotent ERPNext destination for an already authorized and verified invoice."""
from base64 import b64encode
from copy import deepcopy
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
from urllib.parse import urlencode, quote


PURCHASE_INVOICES = "/api/resource/Purchase%20Invoice"
FILES = "/api/resource/File"
INVOICE_IMPORT_KEY = "custom_gudi_import_key"
INVOICE_MANIFEST = "custom_gudi_manifest"
ATTACHMENT_IMPORT_KEY = "custom_gudi_attachment_key"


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

DOCUMENT_CONTROL_FIELDS = {"doctype", "name", "owner", "creation", "modified", "modified_by",
                           "status", "workflow_state", "amended_from"}
CHILD_CONTROL_FIELDS = DOCUMENT_CONTROL_FIELDS | {"docstatus", "parent", "parenttype", "parentfield"}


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
                         expected_payable, ubl=None, checkout_receipt=None):
    if ubl is not None and (not isinstance(ubl, bytes) or not ubl):
        raise ValueError("The authorized UBL original must contain exact bytes.")
    if checkout_receipt is not None and (not isinstance(checkout_receipt, bytes) or not 0 < len(checkout_receipt) <= 4096):
        raise ValueError("The authorized checkout receipt must contain exact bytes.")
    payable = decimal_value(expected_payable)
    if payable is None:
        raise ValueError("The verified invoice payable amount is required.")
    bill = deepcopy(bill)
    if DOCUMENT_CONTROL_FIELDS.intersection(bill) or bill.get("docstatus", 0) not in (0, "0"):
        raise ValueError("Only a new ERPNext draft can be imported.")
    if (bill.get("is_paid", 0) not in (0, "0") or bill.get("cash_bank_account")
            or any(value not in (None, "") and decimal_value(value) != 0
                   for value in (bill.get("paid_amount"), bill.get("base_paid_amount")))):
        raise ValueError("Keep payment outside the ERPNext draft import.")
    items = bill.get("items")
    taxes = bill.get("taxes", [])
    if (not isinstance(items, (list, tuple)) or not items or not isinstance(taxes, (list, tuple))
            or any(not isinstance(row, dict) or CHILD_CONTROL_FIELDS.intersection(row) for row in (*items, *taxes))):
        raise ValueError("Approved invoice draft rows must contain mapped accounting data and no document controls.")
    if any(not {"item_code", "qty", "rate"}.issubset(row) for row in items):
        raise ValueError("Approved invoice items must include the item, quantity and rate.")
    key = import_key(bill["company"], bill["supplier"], bill["bill_no"])
    incoming = {**bill, "docstatus": 0, "is_paid": 0, INVOICE_IMPORT_KEY: key, INVOICE_MANIFEST: manifest_version}
    supplier_scope = {field: bill[field] for field in ("company", "supplier", "bill_no")}
    query = urlencode({"filters": json.dumps(supplier_scope), "fields": json.dumps(["name", INVOICE_IMPORT_KEY])})
    lookup_status, response = request(PURCHASE_INVOICES + "?" + query)
    if lookup_status != 200 or not isinstance(response.get("data"), list):
        raise RuntimeError("ERPNext could not review existing bills in the destination scope.")
    existing_bills = response["data"]
    if len(existing_bills) > 1 or any(row.get(INVOICE_IMPORT_KEY) != key for row in existing_bills):
        raise RuntimeError("Existing unbound ERPNext bills require operator reconciliation.")
    header_fields = HEADER_FIELDS + ("posting_date",) if bill.get("set_posting_time") else HEADER_FIELDS
    saved = recover_or_create(request, PURCHASE_INVOICES, {INVOICE_IMPORT_KEY: key},
                              ["name", INVOICE_MANIFEST], incoming, lambda: before_create("draft"))
    def read_approved_draft():
        status, result = request(PURCHASE_INVOICES + "/" + quote(saved["name"], safe=""))
        draft = result.get("data", {})
        if (status != 200 or draft.get("name") != saved["name"] or draft.get("docstatus") != 0
                or draft.get(INVOICE_MANIFEST) != manifest_version):
            raise RuntimeError("A different verified invoice version or a finalized record already exists.")
        if draft.get("is_paid") not in (0, "0"):
            raise RuntimeError("The ERPNext invoice is outside the draft-only accounting workflow.")
        rounded = decimal_value(draft.get("rounded_total"))
        rounding_adjustment = decimal_value(draft.get("rounding_adjustment"))
        if (draft.get(INVOICE_IMPORT_KEY) != key
                or not matches_mapping(draft, bill, header_fields, HEADER_NUMBERS)
                or not matches_rows(draft.get("items"), items, ITEM_FIELDS, ITEM_NUMBERS)
                or ("taxes" in bill and not matches_rows(draft.get("taxes"), bill["taxes"], TAX_FIELDS, TAX_NUMBERS))
                or decimal_value(draft.get("grand_total")) != payable
                or rounding_adjustment not in {None, Decimal(0)}
                or (draft.get("disable_rounded_total") not in (1, "1")
                    and rounded not in {None, Decimal(0), payable})):
            raise RuntimeError("The ERPNext draft does not match the approved invoice mapping.")
        return draft

    draft_name = read_approved_draft()["name"]

    def attach_original(role, extension, content, hook, label):
        attachment_key = import_key(key, role)

        def before_attachment():
            before_create(hook)
            read_approved_draft()
            # Authority can be withdrawn while waiting for destination readback.
            before_create(hook)

        payload = {
            "file_name": "invoice-" + key[:16] + "." + extension,
            "content": b64encode(content).decode(), "decode": 1,
            "attached_to_doctype": "Purchase Invoice", "attached_to_name": draft_name, "is_private": 1,
            ATTACHMENT_IMPORT_KEY: attachment_key,
        }
        stored = recover_or_create(request, FILES, {ATTACHMENT_IMPORT_KEY: attachment_key},
                                   ["name", "file_url", "is_private", "attached_to_doctype", "attached_to_name"],
                                   payload, before_attachment)
        path = stored.get("file_url")
        if (stored.get("attached_to_doctype") != "Purchase Invoice" or stored.get("attached_to_name") != draft_name
                or stored.get("is_private") != 1 or not isinstance(path, str) or not path.startswith("/private/files/")):
            raise RuntimeError("A different attachment was returned by ERPNext.")
        if read_private(path) != content:
            raise RuntimeError(f"The ERPNext attachment did not match the exact authorized {label}.")
        return stored

    files = {"file": attach_original("invoice-pdf", "pdf", pdf, "attachment", "PDF")}
    if ubl is not None:
        files["ubl_file"] = attach_original("invoice-ubl", "xml", ubl, "ubl-attachment", "UBL")
    if checkout_receipt is not None:
        files["checkout_receipt"] = attach_original(
            "checkout-receipt", "json", checkout_receipt, "checkout-receipt-attachment", "checkout receipt")
    return {"draft": read_approved_draft(), **files}
