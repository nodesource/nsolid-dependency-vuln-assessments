# node-js-dependency-vuln-assessments

This repo is used to

1. Run automated checks for vulnerabilities in Node.js dependencies that have
   already been made public.
2. Track and communicate information about dependency vulnerabilities that
   are public and have not yet been addressed.


Automated checks are currently run through a GitHub action using
[dep_checker](https://github.com/nodejs/nodejs-dependency-vuln-assessments/tree/main/dep_checker).

The reusable `check-vulns.yml` workflow accepts `nsolidRepository` (default:
`nodesource/nsolid`) and `nsolidStream` (default: `main`). To scan a security
release branch, set `nsolidRepository` to `nodesource/nsolid-private` and
`nsolidStream` to the branch or ref. Pass the `NSOLID_REPO_TOKEN` secret with
read access to that repository; manual runs use the same secret configured in
the repository running the workflow. Both inputs are also available for manual
runs. Existing callers can omit the new input and secret.

Scan results are logged and issues are reconciled in the repository running
the workflow, so use a private caller repository for confidential results.

**DO NOT REPORT OR DISCUSS VULNERABILITIES THAT ARE NOT ALREADY
PUBLIC IN THIS REPO**. Please report new vulnerabilities either to
the projects for a specific dependency or report to the Node.js project
as outlined in the Node.js
[SECURITY.md](https://github.com/nodejs/node/blob/main/SECURITY.md) file.


