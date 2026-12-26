
name: TrustLine Secure Pipeline

'on':
  push:
    branches:
      - workstream-3-cicd-security
  pull_request:
    branches:
      - main
      - workstream-3-cicd-security

permissions:
  contents: read

jobs:
  security-check:
    name: Security Pipeline
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v7

      - name: Check repository structure
        run: |
          echo "TrustLine security pipeline started"
          test -f .github/workflows/security-ci.yml
          echo "Workflow structure check passed"

      - name: Set up Python
        uses: actions/setup-python@v7
        with:
          python-version: "3.11"

      # SAST - Static Application Security Testing
      - name: Install Bandit
        run: python -m pip install bandit

      - name: Run SAST scan
        run: bandit -r dependency-firewall/depfw -ll -f json -o bandit-report.json

      - name: Upload SAST report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: bandit-sast-report
          path: bandit-report.json
          if-no-files-found: ignore

      # SCA - Software Composition Analysis
      - name: Install project and pip-audit
        run: |
          python -m pip install pip-audit
          python -m pip install -e ".[test]"
          python -m pip install --upgrade "setuptools>=84.1.0"
        working-directory: dependency-firewall

      - name: Run SCA dependency audit
        run: pip-audit --format=json --output=pip-audit-report.json
        working-directory: dependency-firewall

      - name: Upload SCA report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: pip-audit-sca-report
          path: dependency-firewall/pip-audit-report.json
          if-no-files-found: ignore

      # Secrets Scanning - Gitleaks
      - name: Run Gitleaks secret scan
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

      # Licence Scanning
      - name: Install pip-licenses
        run: python -m pip install pip-licenses

      - name: Run licence scan
        run: pip-licenses --format=json --output-file=license-report.json
        working-directory: dependency-firewall

      - name: Upload licence report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: licence-scan-report
          path: dependency-firewall/license-report.json
          if-no-files-found: ignore

      # Container Image Build
      - name: Build TrustLine dependency-firewall image
        run: |
          docker build \
            -f dependency-firewall/Dockerfile \
            -t trustline-depfw:${{ github.sha }} \
            dependency-firewall

      # Container Security Scanning - Trivy
      - name: Run Trivy container scan
        uses: aquasecurity/trivy-action@0.33.1
        with:
          image-ref: trustline-depfw:${{ github.sha }}
          format: json
          output: trivy-report.json
          severity: HIGH,CRITICAL
          ignore-unfixed: true
          exit-code: '1'

      - name: Upload Trivy report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: trivy-container-scan-report
          path: trivy-report.json
          if-no-files-found: ignore
