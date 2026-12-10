import json
import io
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from dependencies import Dependency, dependencies_info
try:
    from nvdlib.classes import CVE
    from main import keyword_cve_applies, query_nvd
except ImportError as exc:
    raise unittest.SkipTest(f"NVD tests require dep_checker/requirements.txt: {exc}")


def cve(cve_id, product=None, vendor="tatsuhiro-t", version="*", **bounds):
    record = {"id": cve_id, "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}
    if product:
        record["configurations"] = [{"nodes": [{
            "operator": "OR",
            "negate": False,
            "cpeMatch": [{
                "vulnerable": True,
                "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*",
                **bounds,
            }],
        }]}]
    return json.loads(json.dumps(record), object_hook=CVE)


class NVDTests(unittest.TestCase):
    def test_issue_3172_keyword_results(self):
        records = [
            cve("CVE-2024-52811"),
            cve("CVE-2026-40170", "ngtcp2", versionEndExcluding="1.22.1"),
            cve("CVE-2025-13034", "curl", vendor="haxx",
                versionStartIncluding="8.8.0", versionEndExcluding="8.18.0"),
            cve("CVE-2026-78227", "unbound", vendor="nlnetlabs",
                versionStartIncluding="1.22.0", versionEndExcluding="1.26.1"),
        ]
        dep = Dependency(lambda _: "1.26.0", keyword="ngtcp2")
        log = io.StringIO()
        with patch("main.searchCVE", return_value=records) as search, redirect_stderr(log):
            results = query_nvd({"ngtcp2": dep}, None, Path("."))
        search.assert_called_once_with(
            cpeName=None, keywordSearch="ngtcp2", key=None, delay=None,
        )
        # An unanalyzed CVE stays visible for manual triage on keyword searches.
        self.assertEqual([result.id for result in results], ["CVE-2024-52811"])
        self.assertTrue(keyword_cve_applies(records[1], "ngtcp2", "1.22.0"))
        for record in records[1:]:
            self.assertIn(f"{record.id} (ngtcp2 1.26.0)", log.getvalue())

    def test_ngtcp2_uses_versioned_cpe_query(self):
        dep = dependencies_info["ngtcp2"]
        self.assertIsNone(dep.keyword)
        for version in ("1.26.0", "1.22.0"):
            with self.subTest(version=version), \
                 patch.object(dep, "version_parser", return_value=version), \
                 patch("main.searchCVE", return_value=(
                     [] if version == "1.26.0" else
                     [cve("CVE-2026-40170", "ngtcp2", versionEndExcluding="1.22.1")]
                 )) as search:
                results = query_nvd({"ngtcp2": dep}, "test-key", Path("."))
                search.assert_called_once_with(
                    cpeName=f"cpe:2.3:a:tatsuhiro-t:ngtcp2:{version}:*:*:*:*:*:*:*",
                    keywordSearch=None, key="test-key", delay=6,
                )
                self.assertEqual([result.id for result in results],
                                 [] if version == "1.26.0" else ["CVE-2026-40170"])

    def test_version_bounds(self):
        for field, expected in (
            ("versionStartIncluding", [False, True, True]),
            ("versionStartExcluding", [False, False, True]),
            ("versionEndIncluding", [True, True, False]),
            ("versionEndExcluding", [True, False, False]),
        ):
            record = cve("test", "nghttp3", **{field: "1.2.0"})
            with self.subTest(field=field):
                self.assertEqual([
                    keyword_cve_applies(record, "nghttp3", version)
                    for version in ("1.1.9", "1.2.0", "1.2.1")
                ], expected)

    def test_exact_version_and_case(self):
        record = cve("test", "hdrhistogram", version="0.11.2")
        self.assertTrue(keyword_cve_applies(record, "HdrHistogram", "0.11.2"))
        self.assertFalse(keyword_cve_applies(record, "HdrHistogram", "0.11.3"))

    def test_any_vulnerable_match(self):
        record = cve("test", "nghttp3", version="1.0.0")
        node = record.configurations[0].nodes[0]
        node.cpeMatch.extend(cve("test", "nghttp3", version="2.0.0")
                             .configurations[0].nodes[0].cpeMatch)
        self.assertTrue(keyword_cve_applies(record, "nghttp3", "2.0.0"))
        node.cpeMatch[1].vulnerable = False
        self.assertFalse(keyword_cve_applies(record, "nghttp3", "2.0.0"))

    def test_ambiguous_matches_stay_for_triage(self):
        for bound in ("unknown", "1.*"):
            record = cve("test", "nghttp3", versionEndExcluding=bound)
            self.assertTrue(keyword_cve_applies(record, "nghttp3", "1.0.0"))
        record = cve("test", "nghttp3", version="1.0.0")
        self.assertTrue(keyword_cve_applies(record, "nghttp3", "unknown"))
        record.configurations[0].negate = True
        self.assertTrue(keyword_cve_applies(record, "nghttp3", "2.0.0"))
        record.configurations = []
        self.assertTrue(keyword_cve_applies(record, "nghttp3", "2.0.0"))

    def test_qualified_versions_stay_for_triage(self):
        for field, version in (
            ("versionEndIncluding", "0.30.0+build.1"),
            ("versionEndExcluding", "0.30.0-1"),
        ):
            with self.subTest(version=version):
                record = cve("test", "corepack", **{field: "0.30.0"})
                self.assertTrue(keyword_cve_applies(record, "corepack", version))
        record = cve("test", "corepack", version="0.30.0")
        record.configurations[0].nodes[0].cpeMatch[0].criteria = (
            "cpe:2.3:a:nodejs:corepack:0.30.0:rc1:*:*:*:*:*:*"
        )
        self.assertTrue(keyword_cve_applies(record, "corepack", "0.30.0-rc.1"))

    def test_wildcard_product_stays_for_triage(self):
        record = cve("test", "*", vendor="nodejs")
        self.assertTrue(keyword_cve_applies(record, "corepack", "0.30.0"))

    def test_configured_product_aliases(self):
        for name, product, version in (
            ("HdrHistogram", "hdrhistogram_c", "0.11.2"),
            ("CJS Module Lexer", "cjs_module_lexer", "1.0.0"),
        ):
            with self.subTest(name=name):
                dep = dependencies_info[name]
                record = cve("test", product, versionEndExcluding="2.0.0")
                with patch.object(dep, "version_parser", return_value=version), \
                     patch("main.searchCVE", return_value=[record]):
                    self.assertEqual(len(query_nvd({name: dep}, None, Path("."))), 1)
                self.assertFalse(keyword_cve_applies(
                    record, dep.keyword, "2.0.0", dep.nvd_products
                ))

    def test_node_advisory_stays_for_triage(self):
        record = cve("test", "node.js", vendor="nodejs", version="22.0.0")
        for keyword in ("corepack", "uvwasi"):
            self.assertTrue(keyword_cve_applies(record, keyword, "0.30.0"))

    def test_different_numeric_base_version_excludes_qualified_update(self):
        record = cve("test", "nghttp3", version="0.1.0")
        match = record.configurations[0].nodes[0].cpeMatch[0]
        for update in ("-", "rc1", "beta1"):
            match.criteria = f"cpe:2.3:a:ngtcp2:nghttp3:0.1.0:{update}:*:*:*:*:*:*"
            self.assertFalse(keyword_cve_applies(record, "nghttp3", "1.6.0"))
            self.assertTrue(keyword_cve_applies(record, "nghttp3", "0.1.0"))


if __name__ == "__main__":
    unittest.main()
