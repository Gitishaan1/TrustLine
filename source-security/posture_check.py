import json
import urllib.request
import urllib.error

OWNER = "Gitishaan1"
REPO = "TrustLine"

BASE_URL = f"https://api.github.com/repos/{OWNER}/{REPO}"


def github_request(endpoint):
    url = BASE_URL + endpoint
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read())

    except urllib.error.HTTPError as error:
        return error.code, None

    except Exception as error:
        print("[ERROR]", error)
        return None, None


def main():
    print("TrustLine Repository Posture Check")
    print("----------------------------------")

    status, repo = github_request("")

    if status != 200:
        print("[ERROR] Could not read repository information.")
        print("HTTP status:", status)
        print("Check repository access and internet connection.")
        return

    print("[INFO] Repository:", repo["full_name"])
    print("[INFO] Visibility:", repo["visibility"])
    print("[INFO] Default branch:", repo["default_branch"])

    if repo["private"]:
        print("[PASS] Repository is private.")
    else:
        print("[INFO] Repository is public.")

    branch = repo["default_branch"]
    status, protection = github_request(
        f"/branches/{branch}/protection"
    )

    if status == 200:
        print("[PASS] Default branch protection is enabled.")
    elif status in (403, 404):
        print("[UNKNOWN] Branch protection could not be verified.")
        print("Authenticated repository access may be required.")
    else:
        print("[UNKNOWN] Branch protection check returned:", status)

    print("----------------------------------")
    print("Posture check completed.")


if __name__ == "__main__":
    main()
