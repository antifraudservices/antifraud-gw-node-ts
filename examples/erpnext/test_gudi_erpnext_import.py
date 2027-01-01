# Flow contract: confirm the expected draft and its commercial terms before linking the signed PDF.
# A changed line, account mapping, tax, payable amount or applied rounding prevents attachment even on a recovery retry.
# Caller-controlled lifecycle, payment and child ownership fields cannot be written through the draft importer.
# A late mutation of the approved mapping cannot change the submitted draft payload.
# The original PDF stays private and unchanged if adding an authorized XML is interrupted.
# A retry recovers the same draft and both exact, independently keyed representations.
from base64 import b64decode
from copy import deepcopy
import json
from urllib.parse import parse_qs, urlsplit
import unittest

from gudi_erpnext_import import import_invoice_draft, import_key


class DraftReadbackTest(unittest.TestCase):
    def setUp(self):
        self.bill = {
            "company": "Buyer", "supplier": "Vendor", "bill_no": "INV-7", "currency": "CAD",
            "bill_date": "2026-12-27", "due_date": "2027-01-27",
            "items": [{"item_code": "LICENSE", "qty": 1, "rate": "120.00", "expense_account": "Software"}],
            "taxes": [{"charge_type": "Actual", "account_head": "Sales Tax", "tax_amount": "9.00"}],
        }
        self.key = import_key("Buyer", "Vendor", "INV-7")
        self.draft = {**deepcopy(self.bill), "name": "PI-001", "docstatus": 0, "is_paid": 0, "grand_total": 129,
                      "custom_gudi_import_key": self.key, "custom_gudi_manifest": "version"}

    def request(self, path, method="GET", payload=None):
        if path == "/api/resource/Purchase%20Invoice/PI-001":
            return 200, {"data": self.draft}
        if path.startswith("/api/resource/Purchase%20Invoice?"):
            return 200, {"data": [{"name": self.draft["name"], "custom_gudi_import_key": self.key}]}
        if path.startswith("/api/resource/File?"):
            return 200, {"data": []}
        self.fail("An attachment write reached ERPNext for a different draft.")

    def check_rejected(self, before_create=lambda _: None):
        with self.assertRaisesRegex(RuntimeError, "approved invoice mapping"):
            import_invoice_draft(self.request, lambda _: self.fail("Read a private file for an edited draft."),
                                 self.bill, "version", b"%PDF-test", before_create, expected_payable="129.00")

    def test_rejects_edited_quantity_with_the_same_total(self):
        self.draft["items"][0].update(qty=2, rate=60)
        self.check_rejected()

    def test_rejects_different_payable_amount(self):
        self.draft["grand_total"] = 130
        self.check_rejected()

    def test_rejects_rounding_to_zero_before_attachment(self):
        self.draft.update(grand_total=0.40, rounded_total=0, rounding_adjustment=-0.40, disable_rounded_total=0)
        with self.assertRaisesRegex(RuntimeError, "approved invoice mapping"):
            import_invoice_draft(self.request, lambda _: self.fail("Read a private file for a rounded draft."),
                                 self.bill, "version", b"%PDF-test", expected_payable="0.40")

    def test_rejects_a_different_mapped_tax(self):
        self.draft["taxes"][0]["account_head"] = "Other Tax"
        self.check_rejected()

    def test_rechecks_mapping_after_the_before_create_hook(self):
        self.draft["items"][0]["rate"] = 120.0
        self.draft["taxes"][0]["tax_amount"] = 9

        def amend(step):
            self.assertEqual(step, "attachment")
            self.draft["items"][0]["expense_account"] = "Other Expense"

        self.check_rejected(amend)


    def test_rejects_lifecycle_payment_and_parent_controls_before_erp_access(self):
        for field, value in (("docstatus", 1), ("docstatus", "2"), ("is_paid", 1),
                             ("cash_bank_account", "Bank"), ("workflow_state", "Approved"),
                             ("name", "PI-selected"), ("doctype", "Payment Entry")):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "draft"):
                import_invoice_draft(lambda *_: self.fail("An invalid mapping reached ERPNext."),
                                     lambda _: self.fail("An attachment read was attempted."),
                                     {**self.bill, field: value}, "version", b"%PDF-test", expected_payable="129")
        for section, control in (("items", {"parent": "PI-other"}), ("taxes", {"docstatus": 1}),
                                 ("items", {"name": "existing-row"})):
            bill = deepcopy(self.bill)
            bill[section][0].update(control)
            with self.subTest(section=section, control=control), self.assertRaisesRegex(ValueError, "draft"):
                import_invoice_draft(lambda *_: self.fail("An invalid row reached ERPNext."),
                                     lambda _: self.fail("An attachment read was attempted."),
                                     bill, "version", b"%PDF-test", expected_payable="129")

    def test_sends_detached_draft_only_mapping_on_create(self):
        saved = {}
        files = {}
        content = b"%PDF-test"

        def request(path, method="GET", payload=None):
            if path.startswith("/api/resource/Purchase%20Invoice?"):
                query = parse_qs(urlsplit(path).query)
                fields = json.loads(query["fields"][0])
                self.assertEqual(fields[0], "name")
                self.assertIn(fields[1], {"custom_gudi_import_key", "custom_gudi_manifest"})
                return 200, {"data": []}
            if path == "/api/resource/Purchase%20Invoice" and method == "POST":
                self.assertEqual(payload["docstatus"], 0)
                self.assertEqual(payload["is_paid"], 0)
                self.assertEqual(payload["items"][0], self.draft["items"][0])
                saved.update(payload)
                return 201, {"data": {"name": self.draft["name"]}}
            if path.startswith("/api/resource/File?"):
                return 200, {"data": []}
            if path == "/api/resource/File" and method == "POST":
                path = "/private/files/example.pdf"
                files[path] = b64decode(payload["content"], validate=True)
                return 201, {"data": {"file_url": path, "attached_to_name": self.draft["name"],
                                      "attached_to_doctype": "Purchase Invoice", "is_private": 1}}
            return self.request(path, method, payload)

        def amend(step):
            if step == "draft":
                self.bill["items"][0].update(parent="other-draft", rate=220)
                self.bill["is_paid"] = 1

        result = import_invoice_draft(request, files.__getitem__, self.bill, "version", content, amend,
                                      expected_payable="129")
        self.assertEqual(result["draft"], self.draft)
        self.assertEqual(saved["items"][0]["rate"], "120.00")
        self.assertEqual(saved["is_paid"], 0)

    def test_rejects_a_draft_that_would_pay_during_finalization(self):
        self.draft["is_paid"] = 1
        with self.assertRaisesRegex(RuntimeError, "draft-only"):
            import_invoice_draft(self.request, lambda _: self.fail("Read a private file for a paid draft."),
                                 self.bill, "version", b"%PDF-test", expected_payable="129")

    def test_requires_an_authoritative_payment_flag_before_attachment(self):
        del self.draft["is_paid"]
        with self.assertRaisesRegex(RuntimeError, "draft-only"):
            import_invoice_draft(self.request, lambda _: self.fail("Read an attachment without payment status."),
                                 self.bill, "version", b"%PDF-test", expected_payable="129")

    def test_retries_xml_attachment_without_duplicating_or_replacing_pdf(self):
        pdf = b"%PDF-exact"
        xml = b'<?xml version="1.0"?><Invoice/>'
        files = {}
        payloads = {}
        interrupted = True
        attempts = []

        def request(path, method="GET", payload=None):
            nonlocal interrupted
            if path.startswith("/api/resource/File?"):
                filters = json.loads(parse_qs(urlsplit(path).query)["filters"][0])
                found = files.get(filters["custom_gudi_attachment_key"])
                return 200, {"data": [found] if found else []}
            if path == "/api/resource/File" and method == "POST":
                filename = payload["file_name"]
                attempts.append(filename)
                self.assertEqual(payload["is_private"], 1)
                self.assertEqual(payload["attached_to_name"], self.draft["name"])
                if filename.endswith(".xml") and interrupted:
                    interrupted = False
                    return 502, {}
                url = "/private/files/" + filename
                attachment = {"name": filename, "file_url": url, "is_private": 1,
                              "attached_to_doctype": payload["attached_to_doctype"],
                              "attached_to_name": payload["attached_to_name"]}
                files[payload["custom_gudi_attachment_key"]] = attachment
                payloads[url] = b64decode(payload["content"], validate=True)
                return 201, {"data": attachment}
            return self.request(path, method, payload)

        def run(body=xml):
            return import_invoice_draft(request, payloads.__getitem__, self.bill, "version", pdf,
                                        expected_payable="129.00", ubl=body)

        with self.assertRaisesRegex(RuntimeError, "destination write"):
            run()
        pdf_key = import_key(self.key, "invoice-pdf")
        ubl_key = import_key(self.key, "invoice-ubl")
        self.assertEqual(list(files), [pdf_key])
        first_pdf = files[pdf_key]
        retry = run()
        self.assertEqual(retry["file"], first_pdf)
        self.assertEqual(retry["ubl_file"], files[ubl_key])
        self.assertEqual(payloads[retry["file"]["file_url"]], pdf)
        self.assertEqual(payloads[retry["ubl_file"]["file_url"]], xml)
        self.assertEqual(run(), retry)
        self.assertEqual(len(attempts), 3)
        with self.assertRaisesRegex(RuntimeError, "exact authorized UBL"):
            run(b"<Invoice>edited</Invoice>")
        self.assertEqual(payloads[retry["ubl_file"]["file_url"]], xml)
        self.assertEqual(len(attempts), 3)


if __name__ == "__main__":
    unittest.main()
