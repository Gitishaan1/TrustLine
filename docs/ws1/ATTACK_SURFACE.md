Workstream 1 – Attack Surface

Overview

This document identifies potential security risks in the VulnMart application and its source repository.

Application Risks

- Outdated or vulnerable dependencies.
- Insecure API configurations.
- Weak input validation.
- Unprotected service endpoints.

Source Code Risks

- Accidental exposure of secrets.
- Unpinned dependencies.
- Insecure Dockerfile configurations.
- Risky GitHub Actions workflows.

Container and Kubernetes Risks

- Containers running with unnecessary privileges.
- Use of unpinned image tags.
- Insecure deployment configurations.

Repository Risks

- Unprotected main branch.
- Unsigned commits.
- Missing code ownership rules.
- Inadequate review requirements.

Security Measures

- Pre-commit checks.
- Secret scanning.
- Dependency scanning.
- Branch protection.
- Signed commits.
- Repository security posture checks.

All vulnerability demonstrations are restricted to the isolated TrustLine lab environment.
