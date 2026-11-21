# Security policy

mabox is sandbox infrastructure. Security reports should not be opened as public issues when they could expose an isolation escape, credential disclosure, or cross-tenant data access.

Please report security issues privately to the project maintainers with:

- affected version or commit
- runtime and host details
- a minimal reproduction
- impact and required privileges

Do not include production credentials or customer data. Maintainers will acknowledge a report, reproduce it in an isolated environment, and publish a fix or mitigation when disclosure is safe.

Security-sensitive changes require an isolation test and a reviewer familiar with the affected boundary.
