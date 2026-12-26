# How the dependency firewall works (in plain words)

Every program we build uses ready-made code from the internet: Python packages from PyPI, JavaScript packages from npm, Go modules. Installing one runs code written by a stranger, with our permissions. Attackers know this. They publish fake packages with names one letter off a popular one, take over a real maintainer's account and release a poisoned update, or publish a public package with the same name as one of our private ones, hoping our build picks theirs.

**depfw is a checkpoint between our builds and those public stores.** Developers and the pipeline never download packages directly. They ask depfw (PyPI on port 8101, npm on 8102, Go on 8103), and depfw asks the public store on their behalf. Before handing anything back, it checks the package:

1. **Is it on a block list?** Known-bad versions are refused.
2. **Is it one of ours?** Names on workstream 1's internal list come only from our internal store, never from the public one. If someone publishes a public package with our name, we raise an alarm.
3. **Does the name imitate a popular package?** `reqeusts` instead of `requests` is held back.
4. **Is the version brand new?** Versions younger than 7 days wait, because most poisoned releases are discovered within days.
5. **Did the new version gain new powers?** depfw opens the package (without running it) and compares it with the previous version. If an update suddenly reads passwords, runs commands at install time or hides its code, it is held back (research feature R1).
6. **How trustworthy is it overall?** A score from 0 to 100, with every point explained (R7).

Each check gives one of three answers: **allow** (served), **quarantine** (hidden until a person reviews it and writes down why it is safe) or **block** (refused). The strictest answer wins. Versions that are not allowed are simply left out of the list depfw shows, so `pip` or `npm` quietly picks the newest allowed version and the build keeps working.

Every decision is sent to the control plane (workstream 5) in the platform's shared event format, so it appears on the dashboard. Suspicious packages are also reported as findings. If an incident happens, the kill switch (workstream 6) can call `POST /admin/quarantine` with the package name, and depfw stops serving it at once.

The pipeline (workstream 3) also runs `depfw lockcheck`, which fails the build if a project skips the firewall: an extra download source, versions without exact pins, or missing fingerprints.

Start it with `make up-ws2`, stop it with `make down-ws2`. Details: [README.md](README.md), [INTERFACE.md](INTERFACE.md).
