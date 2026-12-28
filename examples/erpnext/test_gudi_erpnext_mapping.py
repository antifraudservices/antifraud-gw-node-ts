# Flow contract: After the SDK verifies and discloses a UBL invoice, the
# accounting worker maps the buyer, supplier, units and declared taxes through a
# trusted installation profile before sending a draft to ERPNext. A missing
# or ambiguous mapping cannot select another customer, supplier or account.
# The supplier issue date remains the bill date regardless of declared periods and deliveries.
from copy import deepcopy
from unittest import TestCase

from gudi_erpnext_mapping import map_erpnext_invoice_draft


class InstallationMappingTest(TestCase):
    def setUp(self):
        self.profile = {
            "source_organization_reference": "org:buyer",
            "company": "Accounting Client",
            "payable_accounts": {"CAD": "Accounts Payable CAD"},
            "suppliers": [{
                "scheme": "synthetic", "id": "seller", "supplier": "Approved ERP Supplier",
                "items": [{"id": "license", "unit": "C62", "item_code": "ERP-LIC",
                           "uom": "Nos", "expense_account": "Licences", "cost_center": "Admin"}],
            }],
        }
        self.invoice = {
            "invoiceId": "INV-1", "issueDate": "2026-12-01", "dueDate": "2026-12-31",
            "currency": "CAD", "supplierId": "seller", "supplierIdScheme": "synthetic",
            "payableAmount": "129.00", "lines": [
                {"itemId": "license", "unit": "C62", "quantity": "3.000000", "unitPrice": "43.00"},
            ],
        }

    def mapped(self, owner="org:buyer"):
        return map_erpnext_invoice_draft(self.profile, owner, self.invoice)

    def test_maps_verified_invoice_using_only_approved_erp_fields(self):
        self.invoice.update({"is_paid": 1, "company": "Other ERP Company"})
        self.invoice["lines"][0].update({"parent": "Old Invoice", "expense_account": "Other Account"})
        self.assertEqual(self.mapped(), {
            "company": "Accounting Client", "supplier": "Approved ERP Supplier",
            "credit_to": "Accounts Payable CAD", "currency": "CAD", "bill_no": "INV-1",
            "bill_date": "2026-12-01", "due_date": "2026-12-31", "taxes": [],
            "disable_rounded_total": 1,
            "items": [{"item_code": "ERP-LIC", "qty": "3.000000", "rate": "43.00", "uom": "Nos",
                       "expense_account": "Licences", "cost_center": "Admin"}],
        })

    def test_keeps_the_supplier_issue_date_when_ubl_has_periods_and_delivery_dates(self):
        original = self.mapped()
        self.invoice.update({
            "invoicePeriods": [{"startDate": "2026-10-01", "endDate": "2026-10-31"}],
            "actualDeliveryDates": ["2026-11-05"],
        })
        self.invoice["lines"][0]["invoicePeriods"] = [{"endDate": "2026-10-15"}]
        self.invoice["lines"][0]["actualDeliveryDates"] = ["2026-11-02"]
        self.assertEqual(self.mapped(), original)
        self.assertEqual(original["bill_date"], self.invoice["issueDate"])
        self.assertNotIn("posting_date", original)

    def test_rejects_unknown_buyer_currency_supplier_item_and_unit(self):
        with self.assertRaisesRegex(ValueError, "source organization"):
            self.mapped("org:different")
        original = deepcopy(self.invoice)
        for fields, message in [
            ({"currency": "USD"}, "currency"),
            ({"supplierId": "unknown"}, "supplier"),
            ({"supplierIdScheme": "different"}, "supplier"),
            ({"lines": [{**original["lines"][0], "itemId": "different"}]}, "item and unit"),
            ({"lines": [{**original["lines"][0], "unit": "HUR"}]}, "item and unit"),
        ]:
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, message):
                self.invoice = {**original, **fields}
                self.mapped()

    def test_absent_scheme_requires_explicit_unschemed_mapping(self):
        self.invoice.pop("supplierIdScheme")
        self.invoice.pop("dueDate")
        with self.assertRaisesRegex(ValueError, "supplier"):
            self.mapped()
        self.profile["suppliers"][0].pop("scheme")
        with self.assertRaisesRegex(ValueError, "supplier"):
            self.mapped()
        self.profile["suppliers"][0]["scheme"] = None
        self.assertNotIn("due_date", self.mapped())

    def test_rejects_ambiguous_supplier_or_item(self):
        supplier = self.profile["suppliers"][0]
        self.profile["suppliers"].append(deepcopy(supplier))
        with self.assertRaisesRegex(ValueError, "supplier"):
            self.mapped()
        self.profile["suppliers"].pop()
        supplier["items"].append(deepcopy(supplier["items"][0]))
        with self.assertRaisesRegex(ValueError, "item and unit"):
            self.mapped()

    def test_rejects_blank_account_and_explicit_unusable_item_setting(self):
        self.profile["payable_accounts"]["CAD"] = ""
        with self.assertRaisesRegex(ValueError, "currency"):
            self.mapped()
        self.profile["payable_accounts"]["CAD"] = "Payable"
        self.profile["suppliers"][0]["items"][0]["uom"] = ""
        with self.assertRaisesRegex(ValueError, "uom"):
            self.mapped()

    def test_maps_declared_tax_amount_only_to_a_unique_approved_account(self):
        self.invoice["taxes"] = [{"schemeId": "GST", "categoryId": "standard", "amount": "6.45"}]
        with self.assertRaisesRegex(ValueError, "tax scheme and category"):
            self.mapped()
        tax = {"scheme": "GST", "category": "standard",
               "account_head": "Input Tax", "cost_center": "Admin"}
        self.profile["tax_accounts"] = [tax, {**tax, "scheme": "PST"}]
        self.assertEqual(self.mapped()["taxes"], [{
            "charge_type": "Actual", "category": "Total", "add_deduct_tax": "Add",
            "included_in_print_rate": 0, "tax_amount": "6.45",
            "account_head": "Input Tax", "cost_center": "Admin", "description": "GST standard",
        }])
        self.profile["tax_accounts"].append({**tax, "account_head": "Wrong Tax Account"})
        with self.assertRaisesRegex(ValueError, "tax scheme and category"):
            self.mapped()
