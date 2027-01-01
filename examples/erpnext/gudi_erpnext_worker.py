"""Private subprocess for the governing Node accounting worker."""
from base64 import b64decode
import json
import sys
from urllib.parse import urlencode

from gudi_erpnext_import import (ATTACHMENT_IMPORT_KEY, FILES, INVOICE_IMPORT_KEY, INVOICE_MANIFEST,
                                  PURCHASE_INVOICES, import_invoice_draft)
from gudi_erpnext_mapping import map_erpnext_invoice_draft
from gudi_erpnext_transport import ErpNextAccountingTransport

MAX_INPUT = 16 * 1024 * 1024


def require_approval(step):
    print(json.dumps({"check": step}), flush=True)
    if sys.stdin.readline(20) != "approved\n":
        raise RuntimeError("The source authorization is unavailable.")


def main():
    payload = sys.stdin.readline(MAX_INPUT + 1)
    if len(payload) > MAX_INPUT or not payload.endswith("\n"):
        raise ValueError("The authorized invoice input exceeds the worker limit.")
    request = json.loads(payload)
    transport = ErpNextAccountingTransport(
        request["erpnextOrigin"], request["credential"], ca_file=request.get("caFile"),
        allow_loopback_http=request["allowLoopbackTest"],
    )
    if request.get("checkDestination") is True:
        for resource, key_field, extra_fields in (
            (PURCHASE_INVOICES, INVOICE_IMPORT_KEY, [INVOICE_MANIFEST]),
            (FILES, ATTACHMENT_IMPORT_KEY, []),
        ):
            query = urlencode({"fields": json.dumps(["name", key_field, *extra_fields]),
                               "filters": json.dumps({key_field: "gudi-destination-readiness"}),
                               "limit_page_length": 1})
            status, response = transport.request(resource + "?" + query)
            rows = response.get("data")
            if status != 200 or not isinstance(rows, list) or len(rows) > 1:
                raise RuntimeError("The ERPNext destination could not verify accounting read access.")
        print(json.dumps({"erpnextDestinationReady": True}), flush=True)
        return
    invoice = request["invoice"]
    bill = map_erpnext_invoice_draft(request["profile"], request["sourceOrganizationReference"], invoice)
    checkout_receipt = request.get("checkoutReceipt")
    result = import_invoice_draft(
        transport.request, transport.read_private, bill, request["manifestVersion"],
        b64decode(request["pdf"], validate=True), require_approval,
        expected_payable=invoice["payableAmount"], ubl=b64decode(request["ubl"], validate=True),
        checkout_receipt=b64decode(checkout_receipt, validate=True) if checkout_receipt is not None else None,
    )
    print(json.dumps({"draftReference": result["draft"]["name"]}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
