# Lockfile fixtures

`ok-*` must pass `depfw lockcheck`. Each `ncNN-*` is intentionally non-compliant and
must fail with the rule named in `tests/test_lockfile.py::EXPECTED`.

| Fixture | Violation | Why it matters |
|---|---|---|
| nc01-py-unpinned | `>=` / no version | build installs whatever is newest, incl. a malicious release |
| nc02-py-no-hash | pinned but no `--hash` | a swapped file on the index is installed silently |
| nc03-py-extra-index | `--extra-index-url` | pip takes the highest version from any index: dependency confusion |
| nc04-py-vcs | git URL requirement | bypasses the firewall and pinning |
| nc05-npm-no-lock | no package-lock.json | `^` ranges resolve differently every build |
| nc06-npm-no-integrity | lock entry without `integrity` | tarball content is not verified |
| nc07-npm-git-dep | `github:` dependency | bypasses the registry and the firewall |
| nc08-npm-foreign-registry | resolved from registry.npmjs.org | bypasses the firewall |
| nc09-go-no-sum | go.mod without go.sum | module content not pinned |
| nc10-go-replace-local | `replace => ../dir` | unreviewed local code replaces a dependency |
| nc11-go-missing-sum | requirement missing from go.sum | that module is not pinned |
| nc12-npm-out-of-sync | package.json != lockfile | `npm ci` fails or installs unreviewed code |
| nc13-py-editable | `-e` install | arbitrary local/VCS code, unpinned |
