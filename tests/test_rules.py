"""Unit tests for all 32 remmap-api-audit rules (API001-API032), positive and negative cases."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from remmap_api_audit.engine import audit_file, audit_text
from remmap_api_audit.rules import RULE_ORDER, RULES

REPO_ROOT = Path(__file__).resolve().parent.parent


def _base_hardened_spec() -> dict[str, Any]:
    """Return a clean OpenAPI 3.1.0 dict that produces 0 findings."""
    return {
        "openapi": "3.1.0",
        "info": {"title": "Clean API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            },
            "schemas": {
                "Item": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "id": {
                            "type": "string",
                            "format": "uuid",
                            "description": "Item UUID",
                            "example": "550e8400-e29b-41d4-a716-446655440000",
                        },
                        "name": {
                            "type": "string",
                            "maxLength": 80,
                            "description": "Item display name",
                            "example": "Widget",
                        },
                    },
                }
            },
        },
        "paths": {
            "/v1/items": {
                "post": {
                    "operationId": "createItem",
                    "summary": "Create a new catalog item",
                    "description": "Validates and stores a new catalog item for the authenticated caller.",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "properties": {
                                        "name": {
                                            "type": "string",
                                            "maxLength": 80,
                                            "description": "Display name",
                                        }
                                    },
                                },
                                "example": {"name": "Widget"},
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Item"},
                                    "example": {"id": "550e8400-e29b-41d4-a716-446655440000", "name": "Widget"},
                                }
                            },
                        },
                        "400": {"description": "Bad request"},
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden"},
                        "429": {"description": "Too Many Requests"},
                    },
                }
            }
        },
    }


def _rule_ids(spec_dict: dict[str, Any]) -> set[str]:
    res = audit_text(json.dumps(spec_dict), target="test.json", input_format="json")
    return {f.rule_id for f in res.findings}


class TestRuleCatalogAndExamples(unittest.TestCase):
    def test_rule_catalog_has_35_rules(self) -> None:
        self.assertEqual(len(RULES), 35)
        self.assertEqual(len(RULE_ORDER), 35)
        for i in range(1, 36):
            self.assertIn(f"API{i:03d}", RULES)

    def test_base_hardened_spec_has_zero_findings(self) -> None:
        self.assertEqual(_rule_ids(_base_hardened_spec()), set())

    def test_example_hardened_yaml_has_zero_findings(self) -> None:
        res = audit_file(REPO_ROOT / "examples" / "hardened-openapi.yaml")
        self.assertEqual(res.findings, [])

    def test_example_vulnerable_yaml_triggers_broad_coverage(self) -> None:
        res = audit_file(REPO_ROOT / "examples" / "vulnerable-openapi.yaml")
        ids = {f.rule_id for f in res.findings}
        for expected in (
            "API001", "API002", "API003", "API004", "API005", "API006", "API007",
            "API009", "API010", "API011", "API012", "API013", "API014", "API015",
            "API016", "API017", "API018", "API019", "API021", "API022", "API023",
            "API024", "API025", "API026", "API027", "API028", "API029", "API030",
        ):
            self.assertIn(expected, ids)


class TestAuthAndTransportRules(unittest.TestCase):
    def test_api001_missing_security(self) -> None:
        spec = _base_hardened_spec()
        del spec["security"]
        self.assertIn("API001", _rule_ids(spec))

    def test_api002_empty_security_on_mutating_op(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items"]["post"]["security"] = [{}]
        self.assertIn("API002", _rule_ids(spec))

    def test_api002_not_fired_on_public_get(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/health"] = {
            "get": {
                "operationId": "getHealth",
                "summary": "Public service health check",
                "security": [{}],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                                "example": {"ok": True},
                            }
                        },
                    },
                    "429": {"description": "Too Many Requests"},
                },
            }
        }
        self.assertNotIn("API002", _rule_ids(spec))

    def test_api003_plaintext_http_server(self) -> None:
        spec = _base_hardened_spec()
        spec["servers"] = [{"url": "http://api.example.com/v1"}]
        res = audit_text(json.dumps(spec), target="s.json")
        f = [x for x in res.findings if x.rule_id == "API003"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "error")

    def test_api003_loopback_http_is_warning_and_scheme_template(self) -> None:
        spec = _base_hardened_spec()
        spec["servers"] = [
            {"url": "http://localhost:8080/v1"},
            {"url": "{scheme}://api.example.com/v1", "variables": {"scheme": {"default": "http", "enum": ["http", "https"]}}},
        ]
        res = audit_text(json.dumps(spec), target="s.json")
        f = [x for x in res.findings if x.rule_id == "API003"]
        self.assertEqual(len(f), 2)
        self.assertEqual({x.severity for x in f}, {"warning", "error"})

    def test_api004_apikey_in_query_vs_header(self) -> None:
        spec = _base_hardened_spec()
        spec["components"]["securitySchemes"]["qKey"] = {"type": "apiKey", "in": "query", "name": "k"}
        self.assertIn("API004", _rule_ids(spec))
        spec["components"]["securitySchemes"]["qKey"]["in"] = "header"
        self.assertNotIn("API004", _rule_ids(spec))

    def test_api005_http_basic_without_https(self) -> None:
        spec = _base_hardened_spec()
        spec["components"]["securitySchemes"]["basic"] = {"type": "http", "scheme": "basic"}
        # HTTPS only -> clean
        self.assertNotIn("API005", _rule_ids(spec))
        # Plaintext server -> API005
        spec["servers"] = [{"url": "http://api.example.com/v1"}]
        self.assertIn("API005", _rule_ids(spec))

    def test_api006_deprecated_oauth2_flows(self) -> None:
        for bad_flow in ("implicit", "password"):
            spec = _base_hardened_spec()
            spec["components"]["securitySchemes"]["oa"] = {
                "type": "oauth2",
                "flows": {bad_flow: {"authorizationUrl": "https://a.example/auth", "tokenUrl": "https://a.example/tok", "scopes": {"items:read": "r"}}},
            }
            self.assertIn("API006", _rule_ids(spec))

    def test_api007_broad_oauth2_scope(self) -> None:
        spec = _base_hardened_spec()
        spec["components"]["securitySchemes"]["oa"] = {
            "type": "oauth2",
            "flows": {"clientCredentials": {"tokenUrl": "https://a.example/tok", "scopes": {"admin": "All"}}},
        }
        self.assertIn("API007", _rule_ids(spec))

    def test_api008_undefined_security_scheme(self) -> None:
        spec = _base_hardened_spec()
        spec["security"] = [{"nonExistentScheme": []}]
        self.assertIn("API008", _rule_ids(spec))

    def test_api009_unconstrained_path_param(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items/{itemId}"] = copy.deepcopy(spec["paths"]["/v1/items"])
        spec["paths"]["/v1/items/{itemId}"]["post"]["operationId"] = "updateItem"
        spec["paths"]["/v1/items/{itemId}"]["post"]["parameters"] = [
            {"name": "itemId", "in": "path", "required": True, "description": "Item ID", "schema": {"type": "string", "maxLength": 64}}
        ]
        self.assertIn("API009", _rule_ids(spec))
        spec["paths"]["/v1/items/{itemId}"]["post"]["parameters"][0]["schema"]["format"] = "uuid"
        self.assertNotIn("API009", _rule_ids(spec))


class TestDataAndInjectionRules(unittest.TestCase):
    def test_api010_sensitive_response_field_and_writeonly_exemption(self) -> None:
        spec = _base_hardened_spec()
        spec["components"]["schemas"]["Item"]["properties"]["password"] = {"type": "string"}
        self.assertIn("API010", _rule_ids(spec))
        spec["components"]["schemas"]["Item"]["properties"]["password"]["writeOnly"] = True
        self.assertNotIn("API010", _rule_ids(spec))

    def test_api011_missing_2xx_response_schema(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items"]["post"]["responses"]["201"] = {"description": "Created"}
        self.assertIn("API011", _rule_ids(spec))

    def test_api012_mass_assignment_additional_properties(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["additionalProperties"]
        self.assertIn("API012", _rule_ids(spec))

    def test_api013_privileged_writable_field_and_readonly_exemption(self) -> None:
        spec = _base_hardened_spec()
        props = spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        props["role"] = {"type": "string", "maxLength": 32, "description": "User role"}
        self.assertIn("API013", _rule_ids(spec))
        props["role"]["readOnly"] = True
        self.assertNotIn("API013", _rule_ids(spec))

    def test_api014_unbounded_string_and_nullable_31(self) -> None:
        spec = _base_hardened_spec()
        props = spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        props["bio"] = {"type": ["string", "null"], "description": "User bio"}
        self.assertIn("API014", _rule_ids(spec))
        props["bio"]["maxLength"] = 500
        self.assertNotIn("API014", _rule_ids(spec))

    def test_api015_unbounded_array_no_duplicate(self) -> None:
        spec = _base_hardened_spec()
        props = spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        props["labels"] = {"type": "array", "description": "Labels", "items": {"type": "string", "maxLength": 20}}
        res = audit_text(json.dumps(spec), target="a.json")
        api015 = [f for f in res.findings if f.rule_id == "API015"]
        self.assertEqual(len(api015), 1)
        props["labels"]["maxItems"] = 10
        self.assertNotIn("API015", _rule_ids(spec))

    def test_api016_unbounded_numeric(self) -> None:
        spec = _base_hardened_spec()
        props = spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        props["qty"] = {"type": "integer", "description": "Quantity"}
        self.assertIn("API016", _rule_ids(spec))
        props["qty"]["maximum"] = 50
        self.assertNotIn("API016", _rule_ids(spec))

    def test_api017_ssrf_url_param_with_and_without_pattern(self) -> None:
        spec = _base_hardened_spec()
        props = spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        props["callback_url"] = {"type": "string", "format": "uri", "maxLength": 2048, "description": "Callback"}
        self.assertIn("API017", _rule_ids(spec))
        props["callback_url"]["pattern"] = r"^https://hooks\.example\.com/"
        self.assertNotIn("API017", _rule_ids(spec))

    def test_api018_collection_get_without_pagination(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items"]["get"] = {
            "operationId": "listItems",
            "summary": "List all catalog items",
            "responses": {
                "200": {
                    "description": "Items",
                    "content": {
                        "application/json": {
                            "schema": {"type": "array", "items": {"$ref": "#/components/schemas/Item"}},
                            "example": [],
                        }
                    },
                },
                "401": {"description": "Unauthorized"},
                "429": {"description": "Too Many Requests"},
            },
        }
        self.assertIn("API018", _rule_ids(spec))
        spec["paths"]["/v1/items"]["get"]["parameters"] = [
            {"name": "limit", "in": "query", "description": "Page size", "schema": {"type": "integer", "maximum": 100}}
        ]
        self.assertNotIn("API018", _rule_ids(spec))


class TestOperationalAndAgentRules(unittest.TestCase):
    def test_api019_rate_limit_via_429_or_header(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["responses"]["429"]
        self.assertIn("API019", _rule_ids(spec))
        spec["paths"]["/v1/items"]["post"]["responses"]["201"]["headers"] = {
            "X-RateLimit-Remaining": {"schema": {"type": "integer"}}
        }
        self.assertNotIn("API019", _rule_ids(spec))

    def test_api020_missing_401_403_on_secured_op(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["responses"]["401"]
        del spec["paths"]["/v1/items"]["post"]["responses"]["403"]
        self.assertIn("API020", _rule_ids(spec))

    def test_api021_missing_400_422_on_op_with_inputs(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["responses"]["400"]
        self.assertIn("API021", _rule_ids(spec))

    def test_api022_wildcard_cors_header_and_extension(self) -> None:
        spec = _base_hardened_spec()
        spec["x-cors"] = {"allowOrigins": ["*"]}
        self.assertIn("API022", _rule_ids(spec))

    def test_api023_unversioned_api(self) -> None:
        spec = _base_hardened_spec()
        spec["servers"] = [{"url": "https://api.example.com"}]
        spec["paths"]["/items"] = spec["paths"].pop("/v1/items")
        self.assertIn("API023", _rule_ids(spec))

    def test_api024_deprecated_without_sunset_or_migration(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items"]["post"]["deprecated"] = True
        self.assertIn("API024", _rule_ids(spec))
        spec["paths"]["/v1/items"]["post"]["responses"]["201"]["headers"] = {
            "Sunset": {"schema": {"type": "string"}}
        }
        self.assertNotIn("API024", _rule_ids(spec))

    def test_api025_wildcard_media_type(self) -> None:
        spec = _base_hardened_spec()
        rb = spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]
        rb["*/*"] = rb.pop("application/json")
        self.assertIn("API025", _rule_ids(spec))

    def test_api026_missing_operation_id(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["operationId"]
        self.assertIn("API026", _rule_ids(spec))

    def test_api027_duplicate_operation_id(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/other"] = copy.deepcopy(spec["paths"]["/v1/items"])
        self.assertIn("API027", _rule_ids(spec))

    def test_api028_thin_description(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items"]["post"]["summary"] = "Add"
        spec["paths"]["/v1/items"]["post"]["description"] = ""
        self.assertIn("API028", _rule_ids(spec))

    def test_api029_missing_property_description(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]["name"]["description"]
        self.assertIn("API029", _rule_ids(spec))

    def test_api030_missing_examples(self) -> None:
        spec = _base_hardened_spec()
        del spec["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["example"]
        self.assertIn("API030", _rule_ids(spec))

    def test_api031_deeply_nested_schema(self) -> None:
        spec = _base_hardened_spec()
        deep: dict[str, Any] = {"type": "string", "maxLength": 10}
        for i in range(8):
            deep = {"type": "object", "additionalProperties": False, "properties": {f"lvl{i}": deep}}
        spec["components"]["schemas"]["Item"] = deep
        self.assertIn("API031", _rule_ids(spec))

    def test_api032_too_many_parameters_and_too_many_operations(self) -> None:
        spec = _base_hardened_spec()
        spec["paths"]["/v1/items"]["post"]["parameters"] = [
            {
                "name": f"p{i}",
                "in": "query",
                "description": f"Param {i}",
                "schema": {"type": "string", "maxLength": 10},
            }
            for i in range(21)
        ]
        self.assertIn("API032", _rule_ids(spec))

        spec2 = _base_hardened_spec()
        base_op = spec2["paths"]["/v1/items"]["post"]
        for i in range(51):
            op = copy.deepcopy(base_op)
            op["operationId"] = f"op{i}"
            spec2["paths"][f"/v1/r{i}"] = {"post": op}
        self.assertIn("API032", _rule_ids(spec2))

    def test_openapi_32_query_method_and_additional_operations(self) -> None:
        spec = _base_hardened_spec()
        spec["openapi"] = "3.2.0"
        spec["paths"]["/v1/items"]["query"] = copy.deepcopy(spec["paths"]["/v1/items"]["post"])
        spec["paths"]["/v1/items"]["query"]["operationId"] = "queryItems"
        spec["paths"]["/v1/items"]["additionalOperations"] = {
            "PURGE": {
                "operationId": "purgeItems",
                "summary": "Purge cached items from edge store",
                "responses": {"204": {"description": "Purged"}, "401": {"description": "Unauthorized"}, "429": {"description": "Rate limited"}},
            }
        }
        res = audit_text(json.dumps(spec), target="o32.json")
        self.assertEqual(res.openapi_version, "3.2.0")
        self.assertEqual(res.operation_count, 3)
        self.assertEqual(res.findings, [])


if __name__ == "__main__":
    unittest.main()
