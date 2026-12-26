# Web application

[← All categories](../README.md) · Part II — Common attacks · 36 attacks

Web apps expose logic to untrusted input, so most web attacks come down to input reaching an
unsafe "sink" — a database query, an HTML page, a shell, a file path, or a deserializer —
without being neutralized first.

```mermaid
flowchart LR
  I["Untrusted input"] --> S{"Reaches an unsafe sink?"}
  S -->|"SQL query"| SQLi["SQL injection"]
  S -->|"HTML output"| XSS["XSS"]
  S -->|"OS command"| CMD["Command injection"]
  S -->|"File path"| TRAV["Path traversal / LFI"]
  S -->|"Server-side fetch"| SSRF["SSRF"]
  S -->|"Deserializer / template"| DES["Deserialization / SSTI"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [SQL injection](01-sql-injection.md) | Critical | SQL injection happens when untrusted input is concatenated into a SQL statement, so attacker text is parsed as SQL and changes the query's logic. |
| [Blind SQL injection](02-blind-sql-injection.md) | High | Blind SQL injection is the same injection flaw as classic SQL injection, but the application does not return query results or errors. |
| [Reflected XSS](03-reflected-xss.md) | High | Reflected XSS occurs when a request parameter is echoed back into the page without encoding, so a crafted link runs attacker JavaScript in the victim's browser. |
| [Stored XSS](04-stored-xss.md) | Critical | Stored XSS happens when malicious script is saved on the server (a comment, profile field, message) and served to everyone who views it, running in each viewer's session. |
| [DOM-based XSS](05-dom-based-xss.md) | High | DOM-based XSS happens when client-side JavaScript writes untrusted data into the DOM through a dangerous sink (`innerHTML`, `document.write`, `eval`), so the payload runs without ever reaching the server. |
| [Cross-site request forgery (CSRF)](06-cross-site-request-forgery-csrf.md) | High | CSRF tricks a logged-in user's browser into sending an authenticated, state-changing request to a site they trust. |
| [Server-side request forgery (SSRF)](07-server-side-request-forgery-ssrf.md) | High | SSRF happens when a server fetches a URL the user supplies, so an attacker can make it request internal services, admin panels or cloud metadata it should never reach. |
| [XML external entity (XXE)](08-xml-external-entity-xxe.md) | High | XXE happens when an XML parser resolves external entities declared in user-supplied XML. |
| [OS command injection](09-os-command-injection.md) | Critical | OS command injection happens when user input reaches a shell command, so shell metacharacters let an attacker run arbitrary commands with the web process's privileges. |
| [Path traversal](10-path-traversal.md) | High | Path traversal (directory traversal) lets an attacker use `../` sequences, encodings or absolute paths in a filename parameter to escape the intended directory and read, or sometimes write, arbitrary files. |
| [Local file inclusion (LFI)](11-local-file-inclusion-lfi.md) | High | Local file inclusion occurs when a file path used in an `include`, `require` or template lookup is attacker-controlled, so the application loads a file the developer never intended. |
| [Remote file inclusion (RFI)](12-remote-file-inclusion-rfi.md) | Critical | Remote file inclusion happens when an application includes a URL supplied by the attacker, so the server fetches and executes attacker-hosted code. |
| [Insecure direct object reference (IDOR)](13-insecure-direct-object-reference-idor.md) | High | An insecure direct object reference exists when an object identifier (for example `/invoice?id=123`) is not checked against the current user's permissions, so changing it exposes other users' data. |
| [Broken access control](14-broken-access-control.md) | Critical | Broken access control is missing or inconsistent authorization that lets users reach functions or data — admin endpoints, other tenants — beyond their role. |
| [Insecure deserialization](15-insecure-deserialization.md) | Critical | Insecure deserialization occurs when an application deserializes attacker-controlled data into live objects, enabling tampering or remote code execution through crafted object graphs. |
| [Server-side template injection (SSTI)](16-server-side-template-injection-ssti.md) | Critical | Server-side template injection occurs when user input is evaluated by a server-side template engine as template source rather than as data, so template syntax executes inside the engine and often reaches full code execution on the server. |
| [Open redirect](17-open-redirect.md) | Medium | An open redirect exists when a redirect parameter accepts any URL, so links on the trusted site silently forward victims to attacker pages. |
| [HTTP request smuggling](18-http-request-smuggling.md) | High | HTTP request smuggling exploits disagreement between front-end and back-end servers about where one request ends — typically `Content-Length` versus `Transfer-Encoding` — so an attacker can hide a request inside another. |
| [Clickjacking](19-clickjacking.md) | Medium | Clickjacking frames the target site invisibly over attacker-controlled UI, so the victim's clicks land on hidden buttons on the real site using their real session. |
| [CORS misconfiguration](20-cors-misconfiguration.md) | High | CORS misconfiguration happens when overly permissive cross-origin headers — typically reflecting the request `Origin` and allowing credentials — let malicious sites read authenticated responses from an API. |
| [Web cache poisoning](21-web-cache-poisoning.md) | High | Web cache poisoning happens when an attacker gets a shared cache (CDN, reverse proxy, framework cache) to store a harmful response under a cache key that ordinary users will request. |
| [Web cache deception](22-web-cache-deception.md) | High | Web cache deception tricks a shared cache into storing a victim's private, authenticated page as if it were a public static file, so the attacker can later fetch it from the cache. |
| [Prototype pollution](23-prototype-pollution.md) | High | Prototype pollution is a JavaScript-specific flaw where attacker-controlled keys such as `__proto__` or `constructor.prototype` let input modify `Object.prototype`, so every object in the process or page inherits attacker-chosen properties. |
| [Host header injection](24-host-header-injection.md) | High | Host header injection happens when an application trusts the `Host` header (or forwarding headers such as `X-Forwarded-Host`) supplied by the client and uses it to build links, redirects, cache entries or routing decisions. |
| [CRLF injection and response splitting](25-crlf-injection-and-response-splitting.md) | Medium | CRLF injection happens when untrusted input containing carriage-return and line-feed characters (`\r\n`) is written into a protocol that uses those characters as delimiters, such as HTTP headers, log files or mail headers. |
| [Unrestricted file upload](26-unrestricted-file-upload.md) | Critical | Unrestricted file upload happens when an application accepts user files without enforcing what they are, where they are stored and how they are served. |
| [NoSQL injection](27-nosql-injection.md) | High | NoSQL injection happens when untrusted input changes the structure of a query sent to a document, key-value or other non-relational database, most often by smuggling query operators or server-side JavaScript into what should be a plain value. |
| [LDAP injection](28-ldap-injection.md) | High | LDAP injection happens when an application builds an LDAP search filter or distinguished name (DN) from untrusted input without escaping, so special characters change the filter's logic. |
| [XPath injection](29-xpath-injection.md) | High | XPath injection happens when an application builds an XPath expression from untrusted input, so attacker text changes which nodes of an XML document are selected. |
| [WebSocket hijacking (CSWSH)](30-websocket-hijacking-cswsh.md) | High | Cross-site WebSocket hijacking (CSWSH) is CSRF applied to the WebSocket handshake: a page on another site opens a WebSocket to the victim application, the browser attaches the victim's cookies, and the server accepts the connection as the logged-in user. |
| [HTTP parameter pollution](31-http-parameter-pollution.md) | Medium | HTTP parameter pollution (HPP) abuses the fact that HTTP does not define what happens when a parameter appears more than once: one component may take the first value, another the last, and a third may join them. |
| [Email header injection](32-email-header-injection.md) | Medium | Email header injection occurs when an application places user input (a name, email address or subject) into the headers of an outgoing message without rejecting line breaks, so the input adds new headers such as extra `Bcc` recipients or replaces the body. |
| [Client-side path traversal (CSPT)](33-client-side-path-traversal-cspt.md) | Medium | Client-side path traversal (CSPT) happens when front-end code builds an API path from attacker-influenced input (a URL parameter, a route segment, a stored value) without encoding it, so dot-segments or extra slashes make the browser send the request to a different endpoint on the same origin. |
| [CSV and formula injection](34-csv-and-formula-injection.md) | Medium | CSV or formula injection happens when an application exports user-supplied values into CSV, XLSX or similar files and a spreadsheet program interprets a cell that starts with a formula trigger character as a formula. |
| [Server-side HTML rendering injection in PDF and image generators](35-server-side-html-rendering-injection-in-pdf-and-image-generators.md) | High | Many applications turn HTML into PDFs, images or previews on the server: invoices, reports, certificates, link previews and screenshots. |
| [Unicode normalization and case-mapping flaws](36-unicode-normalization-and-case-mapping-flaws.md) | Medium | Unicode lets the same visible or logical text be written in several byte sequences, and different components (WAF, application, database, identity provider, file system) normalize, case-fold or compare those sequences differently. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
