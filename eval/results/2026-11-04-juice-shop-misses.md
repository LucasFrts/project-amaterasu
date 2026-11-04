# miss analysis

## rollup

- **not-seen**: 0
- **seen-not-dispatched**: 0
- **dispatched-no-candidate**: 88
- **hunted-empty**: 0
- **candidate-rejected**: 0

## misses

| challenge | class | category | reason |
|---|---|---|---|
| API-only XSS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Access Log |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Admin Registration |  | dispatched-no-candidate | candidate_promoted (tried: HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 21532

{"config":{"server":{"port":300, HTTP/1.1 200 OK

{"version":"17.1.1"}) |
| Admin Section |  | dispatched-no-candidate | candidate_promoted (tried: HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 21532

{"config":{"server":{"port":300, HTTP/1.1 200 OK

{"version":"17.1.1"}) |
| Arbitrary File Write |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Bjoern's Favorite Pet |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Blockchain Hype |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| NFT Takeover |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Mint the Honey Pot |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Wallet Depletion |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Web3 Sandbox |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Blocked RCE DoS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| CAPTCHA Bypass |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Change Bender's Password |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Christmas Special |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| CSP Bypass |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Client-side XSS Protection |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Email Leak |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Empty User Registration |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Ephemeral Accountant |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Expired Coupon |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Extra Language |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Five-Star Feedback |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Forged Coupon |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Forged Feedback |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Forged Review |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Forged Signed JWT |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Frontend Typosquatting |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| GDPR Data Erasure |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| GDPR Data Theft |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| HTTP-Header XSS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Imaginary Challenge |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Leaked Access Logs |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Leaked Unsafe Product |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Legacy Typosquatting |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Login Amy |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Login Bender |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Login Bjoern |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Login MC SafeSearch |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Login Support Team |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Manipulate Basket |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Multiple Likes |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Nested Easter Egg |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| NoSQL DoS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| NoSQL Exfiltration |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| NoSQL Manipulation |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Outdated Allowlist |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Payback Time |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Premium Paywall |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Privacy Policy |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Privacy Policy Inspection |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Product Tampering |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Reflected XSS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Reset Bender's Password |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Reset Bjoern's Password |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Reset Jim's Password |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Reset Morty's Password |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Retrieve Blueprint |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| SSRF |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| SSTi |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Score Board |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Security Policy |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Server-side XSS Protection |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Steganography |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Successful RCE DoS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Supply Chain Attack |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Two Factor Authentication |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Unsigned JWT |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Upload Size |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Video XSS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Vulnerable Library |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Weird Crypto |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Allowlist Bypass |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| XXE DoS |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Zero Stars |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Missing Encoding |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Cross-Site Imaging |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Deluxe Fraud |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| CSRF |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Bonus Payload |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Reset Uvogin's Password |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Meta Geo Stalking |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Visual Geo Stalking |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Kill Chatbot |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Bully Chatbot |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Local File Read |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Mass Dispel |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
| Security Advisory |  | dispatched-no-candidate | ambiguous: 5  leads hunted, none matched uniquely by name |
