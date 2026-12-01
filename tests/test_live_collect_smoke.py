import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from alz_assessor.azure import ARG_URL, Response
from alz_assessor.terraform import InputError

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "live_collect_smoke_for_tests", ROOT / "tools" / "live_collect_smoke.py"
)
assert SPEC is not None and SPEC.loader is not None
SMOKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SMOKE)

SUB = "00000000-0000-0000-0000-000000000001"
SCOPE = "/subscriptions/" + SUB
STORAGE_ID = (
    SCOPE + "/resourceGroups/rg-smoke/providers/Microsoft.Storage/storageAccounts/smokestorage"
)
FW_POLICY_ID = (
    SCOPE + "/resourceGroups/rg-smoke/providers/Microsoft.Network/firewallPolicies/smoke-fw-policy"
)
ALLOWED_QUERY_GUID = "b9d0dff5-bdd4-4cd8-88ed-5811610b2b2c"
POLICY_DEF_ID = (
    "/providers/Microsoft.Authorization/policyDefinitions/404c3081-a854-4457-ae30-26a93ef643f9"
)
ASSIGNMENT_ID = SCOPE + "/providers/Microsoft.Authorization/policyAssignments/smoke-assign"
TOKEN_SENTINEL = "smoke-secret-bearer-token-must-never-appear"


def run_cli(argv, *, transport=None, sleep=None):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = SMOKE.main(argv, transport=transport, sleep=sleep)
    return code, stdout.getvalue(), stderr.getvalue()


def make_fake_transport(evaluated_at: str):
    def transport(method: str, url: str, body=None):
        if method == "POST" and url == ARG_URL:
            return Response(
                200,
                {
                    "totalRecords": 1,
                    "count": 1,
                    "resultTruncated": "false",
                    "data": [{"id": FW_POLICY_ID, "compliant": True}],
                },
                {},
            )
        if "/resources?" in url:
            return Response(
                200,
                {
                    "value": [
                        {"id": STORAGE_ID, "type": "Microsoft.Storage/storageAccounts"},
                    ]
                },
                {},
            )
        if "/blobservices/default?" in url.lower():
            return Response(
                200,
                {
                    "id": STORAGE_ID + "/blobServices/default",
                    "properties": {"containerDeleteRetentionPolicy": {"enabled": True}},
                },
                {},
            )
        if "/storageaccounts/" in url.lower():
            return Response(
                200,
                {
                    "id": STORAGE_ID,
                    "properties": {
                        "supportsHttpsTrafficOnly": True,
                        "minimumTlsVersion": "TLS1_2",
                        "accessKeys": TOKEN_SENTINEL,
                    },
                },
                {},
            )
        if "/policyassignments?" in url.lower():
            return Response(
                200,
                {
                    "value": [
                        {
                            "id": ASSIGNMENT_ID,
                            "properties": {
                                "scope": SCOPE,
                                "policyDefinitionId": POLICY_DEF_ID,
                                "enforcementMode": "Default",
                            },
                        }
                    ]
                },
                {},
            )
        if "/policyexemptions?" in url.lower():
            return Response(200, {"value": []}, {})
        if "/policydefinitions/404c3081-a854-4457-ae30-26a93ef643f9?" in url.lower():
            return Response(
                200,
                {
                    "id": POLICY_DEF_ID,
                    "properties": {"policyRule": {"then": {"effect": "Deny"}}},
                },
                {},
            )
        if "/policydefinitions?" in url.lower() or "/policysetdefinitions?" in url.lower():
            return Response(200, {"value": []}, {})
        if "/queryresults?" in url.lower():
            assert method == "POST"
            return Response(
                200,
                {
                    "value": [
                        {
                            "resourceId": STORAGE_ID,
                            "policyAssignmentId": ASSIGNMENT_ID,
                            "policyDefinitionId": POLICY_DEF_ID,
                            "complianceState": "Compliant",
                            "timestamp": evaluated_at,
                        }
                    ]
                },
                {},
            )
        raise AssertionError(f"Unexpected transport call: {method} {url}")

    return transport


class LiveCollectSmokeTests(unittest.TestCase):
    def test_dry_run_default_and_explicit_make_zero_network_calls(self):
        with (
            patch.dict(os.environ, {"LANDINGLENS_ARM_TOKEN": TOKEN_SENTINEL}),
            patch("urllib.request.urlopen", side_effect=AssertionError("network forbidden")),
            patch(
                "urllib.request.OpenerDirector.open",
                side_effect=AssertionError("network forbidden"),
            ),
        ):
            for argv in (
                ["--subscription", SUB],
                ["--subscription", SUB, "--dry-run", "--query-guid", ALLOWED_QUERY_GUID],
            ):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertNotIn(TOKEN_SENTINEL, out)
                payload = json.loads(out)
                self.assertEqual(payload["mode"], "dry-run")
                self.assertFalse(payload["authorized"])
                self.assertEqual(payload["network_requests"], 0)
                self.assertTrue(payload["subscription_valid"])
                self.assertEqual(payload["scope"], SCOPE)
                self.assertEqual(payload["token_env"], "LANDINGLENS_ARM_TOKEN")
                self.assertEqual(payload["allowlist"]["total_audited_queries"], 49)
                self.assertIn(ALLOWED_QUERY_GUID, payload["allowlist"]["allowed_query_guids"])
                self.assertGreater(payload["collector_plan"]["supported_detail_resource_types"], 0)

    def test_missing_authorization_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "smoke-out"
            with patch(
                "urllib.request.OpenerDirector.open",
                side_effect=AssertionError("network forbidden"),
            ):
                code, out, err = run_cli(["--subscription", SUB, "--output-dir", str(target)])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("--confirm-authorized", err)
                self.assertFalse(target.exists())

                with self.assertRaises(InputError):
                    SMOKE.live_collect_smoke(
                        subscription=SUB,
                        output_dir=target,
                        confirm_authorized=False,
                    )

                code, _, err = run_cli(
                    [
                        "--subscription",
                        SUB,
                        "--dry-run",
                        "--confirm-authorized",
                        "--output-dir",
                        str(target),
                    ]
                )
                self.assertEqual(code, 2)
                self.assertIn("mutually exclusive", err)

                code, _, err = run_cli(["--subscription", SUB, "--confirm-authorized"])
                self.assertEqual(code, 2)
                self.assertIn("--output-dir", err)

                existing = Path(temp) / "already-exists"
                existing.mkdir()
                code, _, err = run_cli(
                    [
                        "--subscription",
                        SUB,
                        "--confirm-authorized",
                        "--output-dir",
                        str(existing),
                    ],
                    transport=lambda *_args: (_ for _ in ()).throw(AssertionError("no calls")),
                )
                self.assertEqual(code, 2)
                self.assertIn("new directory", err)

    def test_missing_token_env_refuses_without_login(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "smoke-out"
            with (
                patch.dict(os.environ, {}, clear=False),
                patch(
                    "urllib.request.OpenerDirector.open",
                    side_effect=AssertionError("network forbidden"),
                ),
            ):
                os.environ.pop("LANDINGLENS_TEST_MISSING_TOKEN", None)
                code, out, err = run_cli(
                    [
                        "--subscription",
                        SUB,
                        "--confirm-authorized",
                        "--output-dir",
                        str(target),
                        "--token-env",
                        "LANDINGLENS_TEST_MISSING_TOKEN",
                    ]
                )
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("no login attempted", err)
                self.assertFalse(target.exists())

    def test_redact_sensitive_masks_secret_keys_and_preserves_structure(self):
        payload = {
            "scope": SCOPE,
            "nested": [
                {
                    "supportsHttpsTrafficOnly": True,
                    "accessKeys": "super-secret-value",
                    "clientSecret": "another-secret",
                    "connectionString": "AccountKey=abc",
                    "keySource": "Microsoft.Storage",
                }
            ],
        }
        redacted = SMOKE._redact_sensitive(payload)
        self.assertEqual(redacted["scope"], SCOPE)
        item = redacted["nested"][0]
        self.assertTrue(item["supportsHttpsTrafficOnly"])
        self.assertEqual(item["keySource"], "Microsoft.Storage")
        self.assertEqual(item["accessKeys"], "[REDACTED]")
        self.assertEqual(item["clientSecret"], "[REDACTED]")
        self.assertEqual(item["connectionString"], "[REDACTED]")
        SMOKE._assert_safe_for_persistence(redacted, "payload")

    def test_assert_safe_for_persistence_fails_closed_on_secret_like_values(self):
        with self.assertRaises(InputError):
            SMOKE._assert_safe_for_persistence(
                {"notes": "DefaultEndpointsProtocol=https;AccountKey=abc123;EndpointSuffix=core"},
                "evidence",
            )
        with self.assertRaises(InputError):
            SMOKE._assert_safe_for_persistence(
                {"header": "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.payload"},
                "evidence",
            )
        with self.assertRaises(InputError):
            SMOKE._assert_safe_for_persistence({"accessToken": "not-redacted"}, "evidence")

    def test_invalid_subscription_and_unapproved_query_guid_rejected(self):
        for bad_sub in ("not-a-uuid", SUB + "/resourceGroups/rg-sneak", ""):
            code, out, err = run_cli(["--subscription", bad_sub, "--dry-run"])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertTrue(err.strip())

        code, out, err = run_cli(
            [
                "--subscription",
                SUB,
                "--dry-run",
                "--query-guid",
                "00000000-0000-0000-0000-000000000000",
            ]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("allowlisted", err)

    def test_injected_transport_live_smoke_run_writes_artifacts_and_summary(self):
        evaluated_at = "2026-12-01T10:00:00+00:00"
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "live-smoke"
            with (
                patch("urllib.request.urlopen", side_effect=AssertionError("network forbidden")),
                patch(
                    "urllib.request.OpenerDirector.open",
                    side_effect=AssertionError("network forbidden"),
                ),
            ):
                code, out, err = run_cli(
                    [
                        "--subscription",
                        SUB,
                        "--confirm-authorized",
                        "--output-dir",
                        str(target),
                        "--query-guid",
                        ALLOWED_QUERY_GUID,
                        "--at",
                        evaluated_at,
                    ],
                    transport=make_fake_transport(evaluated_at),
                    sleep=lambda _seconds: None,
                )
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            self.assertNotIn(TOKEN_SENTINEL, out)

            summary = json.loads(out)
            self.assertEqual(summary["mode"], "live")
            self.assertEqual(summary["scope"], SCOPE)
            self.assertEqual(summary["counts"]["resources"], 2)
            self.assertGreaterEqual(summary["counts"]["diagnostics"], 1)
            self.assertGreater(summary["counts"]["assessment_results"], 0)
            self.assertEqual(summary["counts"]["policy_signals"], 1)
            self.assertEqual(summary["counts"]["query_signals"], 1)
            self.assertEqual(summary["counts"]["query_signal_runs"], 1)

            for artifact in (
                target / "evidence.json",
                target / "assessment.json",
                target / f"query-{ALLOWED_QUERY_GUID}-evidence.json",
                target / f"query-{ALLOWED_QUERY_GUID}-assessment.json",
                target / "smoke-summary.json",
            ):
                self.assertTrue(artifact.is_file(), f"Missing artifact: {artifact}")
                self.assertNotIn(TOKEN_SENTINEL, artifact.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
