// Canary fixture bundle. Endpoints below exist so a crawl that actually parses
// JS can be told apart from one that only fetched the HTML.
var API_BASE = "/api/canary-api/v1/";
fetch(API_BASE + "users/me");
fetch(API_BASE + "orders/1");
fetch("/api/canary-api/v1/admin/config");
//# sourceMappingURL=app.bundle.js.map
