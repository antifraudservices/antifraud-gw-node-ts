# Verify a saved document offline from a fresh process

This command exercises the same portable proof verifiers used by the
offline applications. It works with an exported invoice, agreement or
education booklet. Prepare the runtime and trusted policy before the
outage. Each invocation starts with local files and the device clock.

## Prepare the files

1. Export the offline package from the authorized portal. Keep it
   private because it contains the exact digital originals.
2. Get the approved verification policy independently from the issuer
   or responsible authority. The command expects an invoice status
   policy, an exact agreement version and signer policy, or an education
   policy with its approved `subjectReference`, `bookletVersion` and
   `issuers` indexed by issuer reference. A package or QR pair must not
   supply the policy used to decide whether it is trusted. When an invoice
   requires independent delivery or service acceptance, the approved
   policy must set `requireFulfillment` to `true`.
3. To check paper proofs, scan both codes for every required signature.
   Save the scanned text in the JSON shape below. The annex supplies the
   signatures. The saved package supplies the originals and status
   evidence. The annex instructions tell recipients which verification
   file to save. Choose A4 or US Letter when generating the portrait
   proof annex and print at actual size. Fold along the center line
   with the right half behind the left half, then turn the folded
   sheet over to scan the other face. The Gateway uses A4 by default
   for `?format=proof-annex`. Add `&paper=letter` for US Letter or
   `&paper=a4` to request A4 explicitly. Both versions use a fixed
   78.5 mm QR square including the quiet margin.

Install the authorized Antifraud data package that exports the offline
verifiers before disconnecting. During local acceptance, an immutable
candidate may be installed temporarily with `--no-save` and
`--package-lock=false` under the workspace release rules. The current
registry pin does not yet contain these functions. The runner requires
Node.js and accesses only local files.

## Run a check

```bash
node examples/offline/verify.mjs invoice approved-trust.json saved-invoice.json printed-qr.json
node examples/offline/verify.mjs agreement approved-agreement.json saved-agreement.json printed-qr.json
node examples/offline/verify.mjs education approved-booklet.json saved-booklet.json printed-qr.json
```

Omit the last argument to check the signatures already saved in the
package. When supplying scans, provide all required pairs so the command
cannot silently fall back to a saved proof. For an invoice, use the
issuer's pair under `issuer` and the receiver pairs under `acceptances`,
in the order shown in the annex. An invoice with no receiver proofs
uses an empty `acceptances` array.

```json
{"issuer":["<issuer QR 1>","<issuer QR 2>"],"acceptances":[["<receiver QR 1>","<receiver QR 2>"]]}
```

For an agreement, provide one pair for every signer. For education,
provide one pair per credential, in the order of the saved booklet.

```json
[["<QR 1 of the first proof>","<QR 2 of the first proof>"],["<QR 1 of the second proof>","<QR 2 of the second proof>"]]
```

Exit code 0 confirms the whole package under the saved policy. Exit
code 1 means the check failed or could only verify part of the evidence.
Exit code 2 means the command is incomplete or the required verifier is
unavailable. The result contains a status, with counts and the trust
timestamp where supplied by the shared verifier. Verification uses
offline trust as of the signed snapshot. Refresh expired status when
service returns.

## Check actual paper and phone capture

Use a synthetic invoice, agreement or education booklet with its exact
saved package and independently supplied trust. Print the matching
portrait annex at actual size on A4 or US Letter. Measure the 78.5 mm
QR square including the quiet margin. Fold on the vertical line and
capture each face separately with the phone, in the order shown on
the page. For a multi-page annex, finish both faces on each page
before moving to the next.

Keep the captured images local. Decode the QR text and pass the pairs
to the offline verifier with the corresponding package and trust file.
Measure the printed result and repeat the check after substituting a
face from another document. Record the paper size, printer, print
scale, measured width, phone model, capture results, verification
status and denial of the mismatched face. Report raster-generated
images separately from photos taken of physical paper. For a synthetic
historical status fixture, use its recorded capture-time trust window.

## Reproduce the acceptance check

`test/offline-document-verifier.live.mjs` takes an absolute
`ANTIFRAUD_OFFLINE_TEST_FIXTURES` directory with `cases.json`. Each
case identifies a kind, label, independently pinned policy, saved
package, decoded paper scans, altered package, mismatched scans, expected
success status and the original laboratory clock `at` in milliseconds.
The file keys are `policy`, `package`, `scans`, `tampered` and
`wrongScans`. They point to fixture files in the directory. The test
process must be unable to open a network connection and observes that
denial before starting the child processes.

On macOS, with the laboratory dependency installed, run:

```bash
ANTIFRAUD_OFFLINE_TEST_FIXTURES=/absolute/path/to/fixtures \
  sandbox-exec -p '(version 1) (allow default) (deny network*)' \
  node --test test/offline-document-verifier.live.mjs
```
