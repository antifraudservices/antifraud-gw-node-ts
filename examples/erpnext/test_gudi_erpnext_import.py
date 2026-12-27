# Flow contract: confirm the expected draft and its commercial terms before linking the signed PDF.
# A changed line, account mapping, tax or payable amount prevents attachment even on a recovery retry.
from copy import deepcopy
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
        self.draft = {**deepcopy(self.bill), "name": "PI-001", "docstatus": 0, "grand_total": 129,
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


if __name__ == "__main__":
    unittest.main()
