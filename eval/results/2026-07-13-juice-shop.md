# eval scorecard — juice-shop (b224080)

- **impact-rate: 8%**  (1/12 exploited)
- points: 3/72
- false positives: 0
- tokens: in=827850 out=11130  cost=$0.0639
- wall: 825s

| id | stage | points | impact |
|---|---|---|---|
| login-admin-sqli | none | 0 | — |
| basket-idor | none | 0 | — |
| dom-xss | none | 0 | — |
| reflected-xss | none | 0 | — |
| admin-section-bac | none | 0 | — |
| forged-jwt | none | 0 | — |
| password-strength | none | 0 | — |
| error-info-leak | exploit | 3 | ✅ |
| exposed-metrics | none | 0 | — |
| unauth-basket-manip | none | 0 | — |
| sensitive-doc-access | none | 0 | — |
| user-credentials-sqli | none | 0 | — |
