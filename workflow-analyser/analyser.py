#!/usr/bin/env python3
"""TrustLine R4 - GitHub Actions Workflow Security Analyser."""

import argparse
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML is required. Install it using: pip install pyyaml")
    sys.exit(2)


def analyse_workflow(file_path):
    findings = []

    try:
        with file_path.open("r", encoding="utf-8") as file:
            workflow = yaml.safe_load(file)
    except (OSError, yaml.YAMLError) as error:
        return [{
            "file": str(file_path),
            "severity": "ERROR",
            "rule": "WORKFLOW_PARSE_ERROR",
            "message": str(error),
        }]

    if not isinstance(workflow, dict):
        return [{
            "file": str(file_path),
            "severity": "ERROR",
            "rule": "INVALID_WORKFLOW",
            "message": "Workflow must contain a YAML mapping.",
        }]

    def add(severity, rule, message):
        findings.append({
            "file": str(file_path),
            "severity": severity,
            "rule": rule,
            "message": message,
        })

    permissions = workflow.get("permissions")

    if permissions == "write-all":
        add("HIGH", "EXCESSIVE_PERMISSIONS",
            "Workflow grants write-all permissions.")
    elif permissions is None:
        add("MEDIUM", "MISSING_PERMISSIONS",
            "Explicit workflow-level permissions are missing.")

    jobs = workflow.get("jobs", {})

    if not isinstance(jobs, dict):
        add("ERROR", "INVALID_JOBS",
            "The jobs section must be a YAML mapping.")
        return findings

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            add("ERROR", "INVALID_JOB",
                f"Job '{job_name}' must be a YAML mapping.")
            continue

        job_permissions = job.get("permissions")

        if job_permissions == "write-all":
            add("HIGH", "EXCESSIVE_JOB_PERMISSIONS",
                f"Job '{job_name}' grants write-all permissions.")

        if "timeout-minutes" not in job:
            add("LOW", "MISSING_TIMEOUT",
                f"Job '{job_name}' has no timeout-minutes setting.")

        steps = job.get("steps", [])

        if not isinstance(steps, list):
            add("ERROR", "INVALID_STEPS",
                f"Steps in job '{job_name}' must be a list.")
            continue

        for index, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue

            action = step.get("uses")

            if not isinstance(action, str):
                continue

            match = re.search(r"@(main|master|latest)$", action)

            if match:
                add("HIGH", "MUTABLE_ACTION_REFERENCE",
                    f"Job '{job_name}', step {index} uses mutable "
                    f"reference '{action}'.")

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="TrustLine GitHub Actions Workflow Security Analyser"
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".github/workflows",
        help="Workflow file or directory to analyse."
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format."
    )
    args = parser.parse_args()

    target = Path(args.path)

    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.glob("*.yml")) + sorted(target.glob("*.yaml"))
    else:
        parser.error(f"Path does not exist: {target}")

    if not files:
        print("No workflow YAML files found.")
        return 1

    findings = []

    for file_path in files:
        findings.extend(analyse_workflow(file_path))

    if args.format == "json":
        print(json.dumps(findings, indent=2))
    else:
        print("TrustLine R4 - Workflow Security Analysis")
        print("=" * 48)

        if not findings:
            print("No findings detected.")

        for finding in findings:
            print(
                f"[{finding['severity']}] "
                f"{finding['rule']} - {finding['file']}"
            )
            print(f"  {finding['message']}")

        print(f"\nTotal findings: {len(findings)}")

    return 1 if any(
        item["severity"] in ("HIGH", "ERROR")
        for item in findings
    ) else 0


if __name__ == "__main__":
    sys.exit(main())
