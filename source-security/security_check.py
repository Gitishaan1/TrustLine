from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent

def main():
    findings = []

    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue

        if any(x in path.parts for x in
               {".git", "node_modules", ".venv", "vulnmart-clean"}):
            continue

        if path.name != "Dockerfile" and path.suffix not in {".yaml", ".yml"}:
            continue

        content = path.read_text(encoding="utf-8", errors="ignore")
        relative = path.relative_to(ROOT)

        if path.name == "Dockerfile":
            if re.search(r"^\s*FROM\s+\S+:latest\b", content, re.I | re.M):
                findings.append(f"{relative}: uses latest base image")

            if not re.search(r"^\s*USER\s+\S+", content, re.M):
                findings.append(f"{relative}: no non-root USER configured")

        if path.suffix in {".yaml", ".yml"}:
            if re.search(r"privileged:\s*true", content, re.I):
                findings.append(f"{relative}: privileged container")

            if re.search(r"runAsUser:\s*0\b", content):
                findings.append(f"{relative}: container configured as root")

            if re.search(r"image:\s*\S+:latest\b", content):
                findings.append(f"{relative}: uses latest image tag")

    print("TrustLine Source Security Check")
    print("--------------------------------")

    for finding in findings:
        print("[WARNING]", finding)

    print(f"\nTotal findings: {len(findings)}")

if __name__ == "__main__":
    main()
