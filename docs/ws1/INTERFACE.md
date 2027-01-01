Workstream 1 – Interface Documentation

Services

Service| Name| Port
Web| vulnmart-web| 8200
API| vulnmart-api| 8201
Inventory| vulnmart-inventory| 8202

Service Endpoints

Web

- "/health"
- "/products"

API

- "/"
- "/health"
- "/products"
- "/products/{product_id}"

Inventory

- "/health"
- "/inventory"

Internal Package

Package name: "vulnmart-utils"

Package information is maintained in "source-security/internal_packages.txt".

Integration

The services will follow the shared TrustLine service naming, networking, and API contracts.

Note: Database integration is pending confirmation of the shared PostgreSQL arrangement.
