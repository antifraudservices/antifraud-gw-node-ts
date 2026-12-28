"""Map the verified UBL projection through an accounting installation profile."""


def required_text(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"The ERPNext mapping requires {label}.")
    return value


def unique_mapping(matches, label):
    selected = list(matches)
    if len(selected) != 1:
        raise ValueError(f"The ERPNext installation requires exactly one mapping for the {label}.")
    return selected[0]


def map_erpnext_invoice_draft(profile, source_organization_reference, invoice):
    """Build an approved ERP bill from an SDK result and trusted worker settings."""
    owner = required_text(source_organization_reference, "the source organization")
    if owner != profile.get("source_organization_reference"):
        raise ValueError("The ERPNext installation is not approved for the source organization.")

    currency = invoice["currency"]
    payable_account = required_text(profile["payable_accounts"].get(currency), "a payable account for the currency")
    supplier_id = invoice["supplierId"]
    scheme = invoice.get("supplierIdScheme")
    supplier = unique_mapping((
        entry for entry in profile["suppliers"]
        if "scheme" in entry and entry["scheme"] == scheme and entry["id"] == supplier_id
    ), "supplier identifier and scheme")

    items = []
    for line in invoice["lines"]:
        item = unique_mapping((
            entry for entry in supplier["items"]
            if entry["id"] == line["itemId"] and entry["unit"] == line["unit"]
        ), "supplier item and unit")
        items.append({
            "item_code": required_text(item.get("item_code"), "the item code"),
            "qty": line["quantity"],
            "rate": line["unitPrice"],
            **{field: required_text(item[field], field)
               for field in ("uom", "expense_account", "cost_center") if field in item},
        })

    taxes = []
    for tax in invoice.get("taxes", []):
        account = unique_mapping((
            entry for entry in profile.get("tax_accounts", [])
            if entry["scheme"] == tax["schemeId"] and entry["category"] == tax["categoryId"]
        ), "tax scheme and category")
        taxes.append({
            "charge_type": "Actual", "category": "Total", "add_deduct_tax": "Add",
            "included_in_print_rate": 0, "tax_amount": tax["amount"],
            "account_head": required_text(account.get("account_head"), "the tax account"),
            "description": tax["schemeId"] + " " + tax["categoryId"],
            **({"cost_center": required_text(account["cost_center"], "cost_center")}
               if "cost_center" in account else {}),
        })

    return {
        "company": required_text(profile.get("company"), "the company"),
        "supplier": required_text(supplier.get("supplier"), "the ERPNext supplier"),
        "credit_to": payable_account,
        "currency": currency,
        "bill_no": invoice["invoiceId"],
        "bill_date": invoice["issueDate"],
        **({"due_date": invoice["dueDate"]} if "dueDate" in invoice else {}),
        "items": items,
        "taxes": taxes,
        "disable_rounded_total": 1,
    }
