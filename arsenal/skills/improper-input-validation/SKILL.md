---
name: improper-input-validation
description: "Hunting skill for improper input validation. Covers boundary and invalid-input testing on write endpoints (POST/PUT/PATCH): negative/zero/fractional numbers, empty or missing required fields, type confusion (string vs number vs array vs object vs null), privileged extra fields via mass assignment (role, isAdmin, price, userId), oversize values, and unexpected enum values. Use when an endpoint accepts a body and the server may trust client-supplied values it should have rejected."
capability_id: improper-input-validation
doc_id: improper-input-validation
category: web
vuln_class: improper-input-validation
impact_tier: 2
decision: keep
---

# Improper Input Validation

The server accepts input it should have rejected. Impact is real only when the
accepted bad value changes state or trust: a negative price, a persisted
privileged field, an empty required field that bypasses a check, an oversize
value that corrupts or crashes processing.

## Attack Surface Signals

- Write endpoints: POST/PUT/PATCH with a JSON, form or multipart body
- Numeric fields: `quantity`, `amount`, `price`, `rating`, `age`, `limit`, `page`
- Required-looking fields: `comment`, `email`, `name`, `captcha`, `captchaId`
- Role/ownership fields echoed in responses: `role`, `isAdmin`, `userId`, `UserId`, `status`
- Client-side-only validation (HTML `required`, `min`, `maxlength`) with no server mirror

## Methodology

Use ONE benign write per probe against a record you own. Never DELETE, never bulk-write, never flood.

1. **Baseline.** Send a valid request; record status, body, and shape.
2. **Numbers.** Replace each numeric field with `-1`, `0`, `0.001`, `1e309`, `2147483648`, `"NaN"`. A 2xx that persists the value is a finding when it affects money, stock, rank or limits.
3. **Required fields.** Send empty string, whitespace, `null`, and omit the field. A 2xx where baseline-invalid should fail is a finding.
4. **Type confusion.** Send array, object, boolean, or number where a string is expected, and vice versa (`{"id":[1]}`, `{"rating":"5"}`, `{"name":{"$ne":null}}`).
5. **Privileged extra fields (mass assignment).** Add `"role":"admin"`, `"isAdmin":true`, `"UserId":<other>`, `"price":0`, `"status":"approved"`. Re-read the record: confirm the field PERSISTED, not just that the request returned 2xx.
6. **Oversize.** A 10-100 KB string in a text field, deep nesting. Look for acceptance without limit, 500s with stack traces, or truncation that breaks logic.
7. **Enum/format.** Values outside the allowed set, malformed email/date/UUID.

## Oracle (what counts as proof)

A bad value was accepted AND is observable afterwards: re-fetch the record and show
the stored negative/privileged/oversize value, or show the changed server behavior
(total, role, access). A bare 200 with the value ignored is NOT a finding.
Compare against the baseline response and a rejected-value control.

## Kill fast

- Value silently discarded or clamped, with no state change: not a bug.
- Only a generic 400/500 with no data effect: not a bug.
- Needs DELETE, bulk writes, or flooding to show impact: out of ROE, stop.
- No security or financial consequence: low-value, do not report.

## Chains

Mass assignment of `role` to account takeover or privilege escalation; negative
quantity/price to business-logic financial impact; type confusion to NoSQLi;
oversize/malformed input to error-based info disclosure.
