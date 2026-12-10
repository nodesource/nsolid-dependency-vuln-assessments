""" Node.js dependency vulnerability checker

This script queries the National Vulnerability Database (NVD) and the GitHub Advisory Database for vulnerabilities found
in Node's dependencies.

For each dependency in Node's `deps/` folder, the script parses their version number and queries the databases to find
vulnerabilities for that specific version.

If any vulnerabilities are found, the script returns 1 and prints out a list with the ID and a link to a description of
the vulnerability. This is the case except when the ID matches one in the ignore-list (inside `dependencies.py`) in
which case the vulnerability is ignored.
"""

from argparse import ArgumentParser
from dependencies import (
    ignore_list,
    dependencies_info,
    Dependency,
    dependencies_per_branch,
)
from gql import gql, Client
from gql.transport.aiohttp import AIOHTTPTransport
from nvdlib import searchCVE  # type: ignore
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from typing import Optional, List
from pathlib import Path

import json
import logging
import re
import sys
import traceback


class Vulnerability:
    def __init__(self, id: str, url: str, dependency: str, version: str, source: str = "binary", 
                 severity: Optional[str] = None, via: Optional[list] = None, 
                 fix_available: Optional[bool] = None, main_dep_name: Optional[str] = None,
                 main_dep_path: Optional[str] = None, advisory_aliases: Optional[list[str]] = None):
        self.id = id
        self.url = url
        self.dependency = dependency
        self.version = version
        self.source = source  # "binary" or "npm"
        self.severity = severity  # npm audit severity levels
        self.via = via or []  # npm audit vulnerability chain
        self.fix_available = fix_available  # whether fix is available
        self.main_dep_name = main_dep_name  # main dependency name for npm vulnerabilities
        self.main_dep_path = main_dep_path  # path to the main dependency
        self.advisory_aliases = advisory_aliases or []  # alternate IDs for reconciliation migration


class VulnerabilityEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Vulnerability):
            result = {
                "id": obj.id,
                "url": obj.url,
                "dependency": obj.dependency,
                "version": obj.version,
                "source": obj.source,
            }
            # Add npm-specific fields if they exist
            if obj.severity is not None:
                result["severity"] = obj.severity
            if obj.via:
                result["via"] = obj.via
            if obj.main_dep_name is not None:
                result["main_dep_name"] = obj.main_dep_name
            if obj.main_dep_path is not None:
                result["main_dep_path"] = obj.main_dep_path
            if obj.fix_available is not None:
                result["fix_available"] = obj.fix_available
            if obj.advisory_aliases:
                result["advisory_aliases"] = obj.advisory_aliases
            return result
        # Let the base class default method raise the TypeError
        return json.JSONEncoder.default(self, obj)


vulnerability_found_message = """For each dependency and vulnerability, check the following:
- Check that the dependency's version printed by the script corresponds to the version present in the Node repo.
If not, update dependencies.py with the actual version number and run the script again.
- If the version is correct, check the vulnerability's description to see if it applies to the dependency as
used by Node. If not, the vulnerability ID (either a CVE or a GHSA) can be added to the ignore list in
dependencies.py. IMPORTANT: Only do this if certain that the vulnerability found is a false positive.
- Otherwise, the vulnerability found must be remediated by updating the dependency in the Node repo to a
non-affected version, followed by updating dependencies.py with the new version.
"""


github_vulnerabilities_query = gql(
    """
    query($package_name:String!) {
      securityVulnerabilities(package:$package_name, last:10) {
        nodes {
          vulnerableVersionRange
          advisory {
            ghsaId
            identifiers {
              type
              value
            }
            permalink
            withdrawnAt
          }
        }
      }
    }
"""
)

def preferred_advisory_id(advisory: dict) -> str:
    for identifier in advisory.get("identifiers") or []:
        if identifier.get("type") == "CVE" and identifier.get("value"):
            return identifier["value"]
    return advisory["ghsaId"]


def advisory_aliases(advisory: dict, preferred_id: str) -> list[str]:
    aliases: list[str] = []
    for identifier in advisory.get("identifiers") or []:
        value = identifier.get("value")
        if value and value != preferred_id and value not in aliases:
            aliases.append(value)
    return aliases


def merge_vulnerabilities(vulnerabilities: list[Vulnerability]) -> list[Vulnerability]:
    merged: dict[str, Vulnerability] = {}
    ordered: list[Vulnerability] = []

    def index_vulnerability(vuln: Vulnerability) -> None:
        aliases = list(dict.fromkeys(alias for alias in (vuln.advisory_aliases or []) if alias != vuln.id))
        vuln.advisory_aliases = aliases
        for candidate_id in [vuln.id, *aliases]:
            merged[candidate_id] = vuln

    for vuln in vulnerabilities:
        candidate_ids = [vuln.id, *(vuln.advisory_aliases or [])]
        for candidate_id in candidate_ids:
            existing = merged.get(candidate_id)
            if existing is None:
                continue
            aliases = list(existing.advisory_aliases or [])
            for alias in [vuln.id, *(vuln.advisory_aliases or [])]:
                if alias != existing.id and alias not in aliases:
                    aliases.append(alias)
            existing.advisory_aliases = aliases
            index_vulnerability(existing)
            break
        else:
            index_vulnerability(vuln)
            ordered.append(vuln)
    return ordered


def load_openvex_exemptions(repo_path: Path) -> set[str]:
    """Load CVEs marked not_affected or fixed by the repository's OpenVEX document."""
    exemptions: set[str] = set()
    paths = (
        repo_path / "tools" / "vex" / "nsolid.openvex.json",
        repo_path / "share" / "doc" / "nsolid" / "nsolid.openvex.json",
    )
    for path in paths:
        if not path.is_file():
            continue
        try:
            document = json.loads(path.read_text())
            statements = document.get("statements", [])
            loaded = 0
            for statement in statements:
                if statement.get("status") in {"not_affected", "fixed"}:
                    name = statement.get("vulnerability", {}).get("name")
                    if isinstance(name, str):
                        exemptions.add(name)
                        loaded += 1
            print(
                f"Info: loaded {loaded} OpenVEX exemptions from {path}",
                file=sys.stderr,
            )
        except (OSError, json.JSONDecodeError, AttributeError, TypeError) as exc:
            print(f"Warning: unable to read OpenVEX document {path}: {exc}", file=sys.stderr)
    return exemptions


def filter_openvex_exemptions(
    vulnerabilities: list[Vulnerability], exemptions: set[str]
) -> list[Vulnerability]:
    filtered = []
    for vuln in vulnerabilities:
        if any(candidate in exemptions for candidate in [vuln.id, *vuln.advisory_aliases]):
            print(
                f"Info: OpenVEX exemption applied to {vuln.id} ({vuln.dependency})",
                file=sys.stderr,
            )
            continue
        filtered.append(vuln)
    if len(filtered) != len(vulnerabilities):
        print(
            f"Info: OpenVEX filtered {len(vulnerabilities) - len(filtered)} vulnerability findings",
            file=sys.stderr,
        )
    return filtered


def resolve_dependencies(
    repo_path: Path, repo_branch: str
) -> tuple[dict[str, Dependency], list[str]]:
    """Return the dependencies that can be parsed from the checked-out repo.

    Known branches still use their curated dependency list. Unknown branches fall
    back to probing every tracked dependency definition and keeping only the ones
    whose version parser succeeds against the checkout.
    """

    configured_names = dependencies_per_branch.get(repo_branch)
    if configured_names is None:
        candidate_dependencies = dependencies_info
        print(
            f"Info: '{repo_branch}' is not explicitly configured; scanning all known dependency definitions"
        )
    else:
        candidate_dependencies = {
            name: dep
            for name, dep in dependencies_info.items()
            if name in configured_names
        }

    available_dependencies: dict[str, Dependency] = {}
    skipped_dependencies: list[str] = []

    for name, dep in candidate_dependencies.items():
        try:
            dep.version_parser(repo_path)
        except (
            FileNotFoundError,
            RuntimeError,
            ValueError,
            KeyError,
            IndexError,
            AttributeError,
            TypeError,
            OSError,
        ) as exc:
            skipped_dependencies.append(f"{name}: {exc}")
            continue
        available_dependencies[name] = dep

    if not available_dependencies:
        raise RuntimeError(
            f"No supported dependencies could be resolved from '{repo_branch}'"
        )

    if skipped_dependencies:
        print(
            f"Info: Skipping {len(skipped_dependencies)} dependencies that are not present or not parseable in '{repo_branch}'"
        )
        for skipped in skipped_dependencies:
            print(f"  - {skipped}")

    return available_dependencies, skipped_dependencies


def query_ghad(
    dependencies: dict[str, Dependency], gh_token: str, repo_path: Path
) -> list[Vulnerability]:
    """Queries the GitHub Advisory Database for vulnerabilities reported for Node's dependencies.

    The database supports querying by package name in the NPM ecosystem, so we only send queries for the dependencies
    that are also NPM packages.
    """

    deps_in_npm = {
        name: dep for name, dep in dependencies.items() if dep.npm_name is not None
    }

    transport = AIOHTTPTransport(
        url="https://api.github.com/graphql",
        headers={"Authorization": f"bearer {gh_token}"},
    )
    client = Client(
        transport=transport,
        fetch_schema_from_transport=False,
        serialize_variables=True,
        parse_results=True,
    )

    found_vulnerabilities: list[Vulnerability] = list()
    for name, dep in deps_in_npm.items():
        variables_package = {
            "package_name": dep.npm_name,
        }
        result = client.execute(
            github_vulnerabilities_query, variable_values=variables_package
        )
        dep_version = dep.version_parser(repo_path)
        matching_vulns = []
        for vuln in result["securityVulnerabilities"]["nodes"]:
            if vuln["advisory"]["withdrawnAt"] is not None:
                continue
            if dep_version not in SpecifierSet(vuln["vulnerableVersionRange"]):
                continue
            preferred_id = preferred_advisory_id(vuln["advisory"])
            aliases = advisory_aliases(vuln["advisory"], preferred_id)
            if any(candidate_id in ignore_list for candidate_id in [preferred_id, *aliases]):
                continue
            matching_vulns.append((vuln, preferred_id, aliases))
        if matching_vulns:
            found_vulnerabilities.extend(
                [
                    Vulnerability(
                        id=preferred_id,
                        url=vuln["advisory"]["permalink"],
                        dependency=name,
                        version=dep_version,
                        advisory_aliases=aliases,
                    )
                    for vuln, preferred_id, aliases in matching_vulns
                ]
            )

    return found_vulnerabilities


def keyword_cve_applies(
    cve, keyword: str, version: str, products: Optional[set[str]] = None
) -> bool:
    configurations = getattr(cve, "configurations", None)
    if not configurations:
        return True
    products = {product.casefold() for product in products or {keyword}}

    nodes = list(configurations)
    while nodes:
        node = nodes.pop()
        # shortcut: any negation keeps the CVE for triage; refine if it causes false matches.
        if getattr(node, "negate", False):
            return True
        nodes.extend(getattr(node, "nodes", []))
        nodes.extend(getattr(node, "children", []))
        for match in getattr(node, "cpeMatch", []):
            if not match.vulnerable:
                continue
            fields = match.criteria.split(":")
            if len(fields) != 13:
                return True
            if any(char in fields[4] for char in "*?\\"):
                return True
            # A Node.js advisory may describe a bundled dependency, using Node's version.
            if fields[3:5] == ["nodejs", "node.js"]:
                return True
            if fields[4].casefold() not in products:
                continue
            # Only numeric releases have unambiguous ordering across these ecosystems.
            if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
                return True
            installed = Version(version)
            cpe_version = fields[5]
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", cpe_version):
                if installed != Version(cpe_version):
                    continue
            if fields[6] != "*":
                return True
            bounds = (
                ("versionStartIncluding", lambda bound: installed >= bound),
                ("versionStartExcluding", lambda bound: installed > bound),
                ("versionEndIncluding", lambda bound: installed <= bound),
                ("versionEndExcluding", lambda bound: installed < bound),
            )
            versions = [getattr(match, field)
                        for field, _ in bounds if hasattr(match, field)]
            if cpe_version != "*":
                versions.append(cpe_version)
            if not all(
                re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value) for value in versions
            ):
                return True
            if all(compare(Version(getattr(match, field)))
                   for field, compare in bounds if hasattr(match, field)):
                return True
    return False


def query_nvd(
    dependencies: dict[str, Dependency], api_key: Optional[str], repo_path: Path
) -> list[Vulnerability]:
    """Queries the National Vulnerability Database for vulnerabilities reported for Node's dependencies.

    The database supports querying by CPE (Common Platform Enumeration) or by a keyword present in the CVE's
    description.
    Since some of Node's dependencies don't have an associated CPE, we use their name as a keyword in the query.
    """
    deps_in_nvd = {
        name: dep
        for name, dep in dependencies.items()
        if dep.cpe is not None or dep.keyword is not None
    }
    found_vulnerabilities: list[Vulnerability] = list()
    for name, dep in deps_in_nvd.items():
        query_results = [
            cve
            for cve in searchCVE(
                cpeName=dep.get_cpe(repo_path),
                keywordSearch=dep.keyword,
                key=api_key,
                delay=6 if api_key else None,
            )
            if cve.id not in ignore_list
        ]
        if query_results:
            version = dep.version_parser(repo_path)
            for cve in query_results:
                if dep.keyword and not keyword_cve_applies(
                    cve, dep.keyword, version, dep.nvd_products
                ):
                    print(
                        f"Info: NVD keyword filter excluded {cve.id} ({name} {version})",
                        file=sys.stderr,
                    )
                    continue
                # Extract severity from CVE metrics
                severity = None
                try:
                    # Try to get CVSS v3 base severity first
                    if hasattr(cve, 'metrics') and cve.metrics:
                        if hasattr(cve.metrics, 'cvssMetricV31') and cve.metrics.cvssMetricV31:
                            severity = cve.metrics.cvssMetricV31[0].cvssData.baseSeverity
                        elif hasattr(cve.metrics, 'cvssMetricV30') and cve.metrics.cvssMetricV30:
                            severity = cve.metrics.cvssMetricV30[0].cvssData.baseSeverity
                        elif hasattr(cve.metrics, 'cvssMetricV2') and cve.metrics.cvssMetricV2:
                            # CVSS v2 doesn't have baseSeverity, so we'll derive it from baseScore
                            base_score = cve.metrics.cvssMetricV2[0].cvssData.baseScore
                            if base_score >= 7.0:
                                severity = "HIGH"
                            elif base_score >= 4.0:
                                severity = "MEDIUM"
                            else:
                                severity = "LOW"
                except (AttributeError, IndexError, TypeError):
                    # If we can't extract severity, leave it as None
                    pass
                
                found_vulnerabilities.append(
                    Vulnerability(
                        id=cve.id, 
                        url=cve.url, 
                        dependency=name, 
                        version=version,
                        severity=severity
                    )
                )

    return found_vulnerabilities


def main() -> int:
    parser = ArgumentParser(
        description="Query the NVD and the GitHub Advisory Database for new vulnerabilities in Node's dependencies"
    )
    parser.add_argument(
        "node_repo_path",
        metavar="NODE_REPO_PATH",
        type=Path,
        help="the path to Node's repository",
    )
    supported_branches = [k for k in dependencies_per_branch.keys()]
    parser.add_argument(
        "node_repo_branch",
        metavar="NODE_REPO_BRANCH",
        help=(
            "the current branch of the Node/N|Solid repository; known branches use "
            f"curated dependency lists, other branches are scanned by probing available dependencies ({supported_branches})"
        ),
    )
    parser.add_argument(
        "--gh-token",
        help="the GitHub authentication token for querying the GH Advisory Database",
    )
    parser.add_argument(
        "--nvd-key",
        help="the NVD API key for querying the National Vulnerability Database",
    )
    parser.add_argument(
        "--json-output",
        action="store_true",
        help="output results in JSON format",
    )
    parser.add_argument(
        "--scan-file",
        help="write the JSON scan results to this file (implies JSON output to the file). "
        "Diagnostic messages are kept on stderr so the file/stdout stays pure JSON.",
    )
    parser.add_argument(
        "--include-npm",
        action="store_true",
        help="include npm package vulnerability scanning using npm audit",
    )
    parser.add_argument(
        "--npm-timeout",
        type=int,
        default=300,
        help="timeout in seconds for npm operations (default: 300)",
    )
    args = parser.parse_args()
    repo_path: Path = args.node_repo_path
    repo_branch: str = args.node_repo_branch
    gh_token = args.gh_token
    nvd_key = args.nvd_key
    json_output: bool = args.json_output
    scan_file: Optional[str] = args.scan_file
    include_npm: bool = args.include_npm
    npm_timeout: int = args.npm_timeout
    if not repo_path.exists() or not (repo_path / ".git").exists():
        raise RuntimeError(
            "Invalid argument: '{repo_path}' is not a valid Node git repository"
        )
    if gh_token is None:
        print(
            "Warning: GitHub authentication token not provided, skipping GitHub Advisory Database queries",
            file=sys.stderr,
        )
    if nvd_key is None:
        print(
            "Warning: NVD API key not provided, queries will be slower due to rate limiting",
            file=sys.stderr,
        )

    dependencies, skipped_dependencies = resolve_dependencies(repo_path, repo_branch)

    # Track whether every vulnerability source completed successfully. A partial scan must not
    # cause the reconciler to close issues for vulns that simply weren't queried this run.
    scan_complete = True
    if repo_branch in dependencies_per_branch and skipped_dependencies:
        scan_complete = False
        print(
            f"Warning: {len(skipped_dependencies)} curated dependencies could not be resolved for '{repo_branch}'",
            file=sys.stderr,
        )

    ghad_vulnerabilities: list[Vulnerability] = []
    if gh_token is not None:
        try:
            ghad_vulnerabilities = query_ghad(dependencies, gh_token, repo_path)
        except Exception as e:
            scan_complete = False
            print(f"Warning: GitHub Advisory Database query failed: {e}", file=sys.stderr)
            print(traceback.format_exc(), file=sys.stderr)

    nvd_vulnerabilities: list[Vulnerability] = []
    try:
        nvd_vulnerabilities = query_nvd(dependencies, nvd_key, repo_path)
    except Exception as e:
        scan_complete = False
        print(f"Warning: NVD query failed: {e}", file=sys.stderr)
        print(traceback.format_exc(), file=sys.stderr)

    # NPM package vulnerability checking
    npm_vulnerabilities: list[Vulnerability] = []
    if include_npm:
        try:
            # Configure logging for npm audit (logging goes to stderr by default)
            logging.basicConfig(
                level=logging.INFO,
                format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                stream=sys.stderr,
            )

            from npm_audit import NPMAuditChecker
            print("Running npm package vulnerability audit...", file=sys.stderr)
            npm_checker = NPMAuditChecker(repo_path, npm_timeout, gh_token=gh_token, nvd_key=nvd_key)
            npm_vulnerabilities = npm_checker.check_npm_vulnerabilities(Vulnerability)
            if npm_checker.failed_packages:
                scan_complete = False
                print(
                    f"Warning: npm audit was incomplete; {len(npm_checker.failed_packages)} package(s) failed:",
                    file=sys.stderr,
                )
                for failure in npm_checker.failed_packages:
                    print(f"  - {failure}", file=sys.stderr)
            print(f"Found {len(npm_vulnerabilities)} npm package vulnerabilities", file=sys.stderr)
        except ImportError as e:
            scan_complete = False
            print(f"Warning: npm_audit module not found, skipping npm vulnerability checking: {e}", file=sys.stderr)
        except Exception as e:
            scan_complete = False
            print(f"Warning: npm vulnerability checking failed: {e}", file=sys.stderr)
            print(f"Traceback: {traceback.format_exc()}", file=sys.stderr)

    merged_vulnerabilities = merge_vulnerabilities(
        ghad_vulnerabilities + nvd_vulnerabilities + npm_vulnerabilities
    )
    openvex_exemptions = load_openvex_exemptions(repo_path)
    if openvex_exemptions:
        merged_vulnerabilities = filter_openvex_exemptions(
            merged_vulnerabilities, openvex_exemptions
        )
    all_vulnerabilities = {
        "vulnerabilities": merged_vulnerabilities,
        "scan_complete": scan_complete,
    }
    no_vulnerabilities_found = not merged_vulnerabilities

    if scan_file is not None:
        with open(scan_file, "w") as f:
            json.dump(all_vulnerabilities, f, cls=VulnerabilityEncoder)

    if json_output:
        print(json.dumps(all_vulnerabilities, cls=VulnerabilityEncoder))
        return 0 if no_vulnerabilities_found else 1
    elif no_vulnerabilities_found:
        print(f"No new vulnerabilities found ({len(ignore_list)} ignored)")
        return 0
    else:
        print("WARNING: New vulnerabilities found")
        for vuln in all_vulnerabilities["vulnerabilities"]:
            print(
                f"- {vuln.dependency} (version {vuln.version}) : {vuln.id} ({vuln.url})"
            )
        print(f"\n{vulnerability_found_message}")
        return 1


if __name__ == "__main__":
    exit(main())
