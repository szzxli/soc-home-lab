# KEV gaps skipped for lack of public detection detail

These high-risk uncovered KEV entries were reviewed and left uncovered. A skip is recorded here, not in a test file, because the coverage matrix treats any CVE ID in a test file as a test reference.

- CVE-2026-90436 (Apache Axis): the advisory names the SOAP fault exceptionName element, not a request-level detection rule. https://www.cve.org/CVERecord?id=CVE-2026-90436 and http://www.openwall.com/lists/oss-security/2026/11/06/12
- CVE-2024-37152 (Argo CD): the only public path is GET /api/v1/settings, which is unauthenticated by design, so it does not separate attack traffic from normal traffic. https://github.com/advisories/GHSA-87p9-x75h-p4j2
- CVE-2026-123890 (vCenter): public write-ups name TCP 2012 and SRP session-key disclosure, not a distinct request or log signature. https://blog.ostorlab.co/vmware-vcenter-auth-bypass-cve-2026-123890.html
- CVE-2026-116606 (Barracuda ESG): the hunt checklist records that there are no vendor IOCs and no published log lines for this chain. The existing lab detector uses a synthetic appliance-log format, which is not a public indicator. https://trust.barracuda.com/security/pre-authentication-authorization-bypass-command-injection
