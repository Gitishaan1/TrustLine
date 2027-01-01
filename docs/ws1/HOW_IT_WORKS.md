Workstream 1 – How It Works

1. VulnMart Application

VulnMart is a demonstration shopping application made up of three services:

- Web Service: Handles web requests.
- API Service: Provides product information.
- Inventory Service: Provides stock information.

2. Source Security

Pre-commit hooks will check source files before commits. Secret scanning will help identify accidentally exposed credentials.

3. Ground Truth

The ground truth file will record intentionally introduced security issues, their locations, categories, severity, and expected detection tools.

4. Clean Comparison

The vulnmart-clean directory will contain a clean version of the application. It will help measure false-positive security findings.

5. Repository Security

Repository protections will include branch protection, signed commits, code ownership, and review requirements.

6. Security Posture Checker

A checker will examine repository security settings and report relevant findings.

7. Integration

WS1 components will integrate with the shared TrustLine platform according to the agreed service contracts.

Status

Implementation and integration are in progress.
