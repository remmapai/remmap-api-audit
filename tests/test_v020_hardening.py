"""Adversarial regression tests for remmap-api-audit v0.2.0 hardening."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from remmap_api_audit.cli import main as cli_main
from remmap_api_audit.engine import audit_file, audit_text, discover_spec_files
from remmap_api_audit.fixer import apply_fixes
from remmap_api_audit.mcp_server import handle_request


def _ids(res_findings: list[Any]) -> set[str]:
    return {f.rule_id for f in res_findings}


class TestWebhooksAndCallbacks(unittest.TestCase):
    def test_unauthenticated_top_level_webhook_audited(self) -> None:
        spec = {
            "openapi": "3.1.0",
            "info": {"title": "Webhook API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "webhooks": {
                "orderCreated": {
                    "post": {
                        "summary": "Receive order creation event",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "callback_url": {"type": "string", "format": "uri"},
                                            "role": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "OK",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"api_key": {"type": "string"}},
                                        }
                                    }
                                },
                            }
                        },
                    }
                }
            },
        }
        res = audit_text(json.dumps(spec), target="wh.json", input_format="json")
        ids = _ids(res.findings)
        self.assertGreaterEqual(res.operation_count, 1)
        for expected in ("API001", "API010", "API012", "API013", "API017", "API019", "API026"):
            self.assertIn(expected, ids, f"Expected {expected} on unauthenticated webhook")

    def test_unauthenticated_operation_callback_and_http_callback_url(self) -> None:
        spec = {
            "openapi": "3.1.0",
            "info": {"title": "Callback API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "securitySchemes": {
                    "bearerAuth": {"type": "http", "scheme": "bearer"}
                }
            },
            "paths": {
                "/v1/subscriptions": {
                    "post": {
                        "operationId": "createSubscription",
                        "summary": "Subscribe to webhook events",
                        "security": [{"bearerAuth": []}],
                        "callbacks": {
                            "onEvent": {
                                "http://listener.example.com/hook": {
                                    "post": {
                                        "summary": "Deliver event payload to subscriber",
                                        "security": [{}],
                                        "responses": {
                                            "200": {
                                                "description": "Ack",
                                                "content": {
                                                    "application/json": {
                                                        "schema": {
                                                            "type": "object",
                                                            "properties": {"secret": {"type": "string"}},
                                                        }
                                                    }
                                                },
                                            }
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {
                            "201": {"description": "Created"},
                            "401": {"description": "Unauthorized"},
                            "403": {"description": "Forbidden"},
                            "429": {"description": "Too Many Requests"},
                        },
                    }
                }
            },
        }
        res = audit_text(json.dumps(spec), target="cb.json", input_format="json")
        ids = _ids(res.findings)
        self.assertEqual(res.operation_count, 2)
        for expected in ("API002", "API003", "API010", "API019", "API026"):
            self.assertIn(expected, ids, f"Expected {expected} on callback operation")


class TestLocalAndExternalRefs(unittest.TestCase):
    def test_relative_local_file_refs_path_and_nested_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "paths").mkdir()
            (root / "schemas").mkdir()

            (root / "schemas" / "user.json").write_text(
                json.dumps(
                    {
                        "components": {
                            "schemas": {
                                "User": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "string", "format": "uuid"},
                                        "password_hash": {"type": "string"},
                                    },
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            (root / "paths" / "admin.yaml").write_text(
                """get:
  operationId: getAdminUsers
  summary: Fetch admin user records
  responses:
    "200":
      description: OK
      content:
        application/json:
          schema:
            $ref: "../schemas/user.json#/components/schemas/User"
""",
                encoding="utf-8",
            )

            main_spec = root / "openapi.yaml"
            main_spec.write_text(
                """openapi: "3.1.0"
info:
  title: Multi-File API
  version: "1.0.0"
servers:
  - url: https://api.example.com/v1
paths:
  /v1/admin/users:
    $ref: "./paths/admin.yaml"
""",
                encoding="utf-8",
            )

            res = audit_file(main_spec)
            ids = _ids(res.findings)
            self.assertEqual(res.operation_count, 1)
            self.assertIn("API001", ids)
            self.assertIn("API010", ids)
            self.assertNotIn("API033", ids)

    def test_path_traversal_ref_blocked_by_default_and_allowed_with_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td)
            spec_dir = outer / "api"
            spec_dir.mkdir()
            (outer / "shared.json").write_text(
                json.dumps(
                    {
                        "type": "object",
                        "properties": {"credit_card": {"type": "string"}},
                    }
                ),
                encoding="utf-8",
            )
            spec_file = spec_dir / "openapi.json"
            spec_file.write_text(
                json.dumps(
                    {
                        "openapi": "3.1.0",
                        "info": {"title": "Traversal Test", "version": "1.0.0"},
                        "servers": [{"url": "https://api.example.com/v1"}],
                        "security": [{"bearerAuth": []}],
                        "components": {
                            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}
                        },
                        "paths": {
                            "/v1/billing": {
                                "get": {
                                    "operationId": "getBilling",
                                    "summary": "Retrieve billing info",
                                    "responses": {
                                        "200": {
                                            "description": "OK",
                                            "content": {
                                                "application/json": {
                                                    "schema": {"$ref": "../shared.json"}
                                                }
                                            },
                                        },
                                        "401": {"description": "Unauthorized"},
                                        "429": {"description": "Too Many Requests"},
                                    },
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Default: blocked with API033
            res_blocked = audit_file(spec_file)
            self.assertIn("API033", _ids(res_blocked.findings))
            self.assertNotIn("API010", _ids(res_blocked.findings))

            # Explicit opt-in: resolves and catches API010
            res_allowed = audit_file(spec_file, allow_parent_refs=True)
            self.assertNotIn("API033", _ids(res_allowed.findings))
            self.assertIn("API010", _ids(res_allowed.findings))

    def test_remote_missing_and_cyclic_refs_handled_safely(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.json").write_text(json.dumps({"$ref": "./b.json"}), encoding="utf-8")
            (root / "b.json").write_text(json.dumps({"$ref": "./a.json"}), encoding="utf-8")
            spec_file = root / "spec.json"
            spec_file.write_text(
                json.dumps(
                    {
                        "openapi": "3.1.0",
                        "info": {"title": "Broken Refs", "version": "1.0.0"},
                        "servers": [{"url": "https://api.example.com/v1"}],
                        "paths": {
                            "/v1/remote": {"$ref": "https://evil.example.com/paths/remote.yaml"},
                            "/v1/missing": {"$ref": "./does-not-exist.yaml"},
                            "/v1/cycle": {
                                "get": {
                                    "operationId": "getCycle",
                                    "summary": "Test cyclic local ref safety",
                                    "responses": {
                                        "200": {
                                            "description": "OK",
                                            "content": {
                                                "application/json": {
                                                    "schema": {"$ref": "./a.json"}
                                                }
                                            },
                                        }
                                    },
                                }
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            res = audit_file(spec_file)
            api033 = [f for f in res.findings if f.rule_id == "API033"]
            self.assertGreaterEqual(len(api033), 2)
            msgs = " ".join(f.message for f in api033)
            self.assertIn("https://evil.example.com/paths/remote.yaml", msgs)
            self.assertIn("./does-not-exist.yaml", msgs)


class TestServersOAuthAndBFLA(unittest.TestCase):
    def test_path_and_operation_http_server_overrides_and_basic_auth(self) -> None:
        spec = {
            "openapi": "3.1.0",
            "info": {"title": "Server Override API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "security": [{"basicAuth": []}],
            "components": {
                "securitySchemes": {
                    "basicAuth": {"type": "http", "scheme": "basic"}
                }
            },
            "paths": {
                "/v1/legacy": {
                    "servers": [{"url": "http://legacy.example.com/v1"}],
                    "get": {
                        "operationId": "getLegacy",
                        "summary": "Fetch legacy records",
                        "servers": [{"url": "http://op-override.example.com/v1"}],
                        "responses": {
                            "200": {"description": "OK"},
                            "401": {"description": "Unauthorized"},
                            "429": {"description": "Too Many Requests"},
                        },
                    },
                }
            },
        }
        res = audit_text(json.dumps(spec), target="srv.json", input_format="json")
        api003 = [f for f in res.findings if f.rule_id == "API003"]
        self.assertEqual(len(api003), 2)
        self.assertTrue(all(f.severity == "error" for f in api003))
        # Path/op plaintext override also triggers API005 for Basic Auth!
        self.assertIn("API005", _ids(res.findings))

    def test_oauth2_and_oidc_plaintext_http_urls(self) -> None:
        spec = {
            "openapi": "3.1.0",
            "info": {"title": "OAuth HTTP API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "http://auth.example.com/authorize",
                                "tokenUrl": "http://auth.example.com/token",
                                "refreshUrl": "http://auth.example.com/refresh",
                                "scopes": {"items:read": "Read items"},
                            }
                        },
                    },
                    "oidc": {
                        "type": "openIdConnect",
                        "openIdConnectUrl": "http://idp.example.com/.well-known/openid-configuration",
                    },
                }
            },
            "paths": {},
        }
        res = audit_text(json.dumps(spec), target="oauth.json", input_format="json")
        api034 = [f for f in res.findings if f.rule_id == "API034"]
        self.assertEqual(len(api034), 4)
        self.assertTrue(all(f.severity == "error" for f in api034))

    def test_bfla_admin_and_delete_empty_or_read_only_scopes(self) -> None:
        spec = {
            "openapi": "3.1.0",
            "info": {"title": "BFLA API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "https://auth.example.com/authorize",
                                "tokenUrl": "https://auth.example.com/token",
                                "scopes": {
                                    "users:read": "Read users",
                                    "admin:write": "Admin write",
                                    "orders:delete": "Delete orders",
                                },
                            }
                        },
                    }
                }
            },
            "paths": {
                "/v1/admin/users": {
                    "post": {
                        "operationId": "adminCreateUser",
                        "summary": "Create an admin user",
                        "security": [{"oauth": []}],
                        "responses": {"201": {"description": "Created"}, "401": {"description": "No"}, "429": {"description": "RL"}},
                    }
                },
                "/v1/internal/settings": {
                    "get": {
                        "operationId": "getInternalSettings",
                        "summary": "Read internal system settings",
                        "security": [{"oauth": ["users:read"]}],
                        "responses": {"200": {"description": "OK"}, "401": {"description": "No"}, "429": {"description": "RL"}},
                    }
                },
                "/v1/orders/{orderId}": {
                    "delete": {
                        "operationId": "deleteOrder",
                        "summary": "Delete an order permanently",
                        "security": [{"oauth": ["orders:delete"]}],
                        "parameters": [
                            {"name": "orderId", "in": "path", "required": True, "description": "Order ID", "schema": {"type": "string", "format": "uuid"}}
                        ],
                        "responses": {"204": {"description": "Deleted"}, "401": {"description": "No"}, "429": {"description": "RL"}},
                    }
                },
                "/v1/admin/safe": {
                    "post": {
                        "operationId": "adminSafeAction",
                        "summary": "Safe admin action with explicit scope",
                        "security": [{"oauth": ["admin:write"]}],
                        "responses": {"200": {"description": "OK"}, "401": {"description": "No"}, "429": {"description": "RL"}},
                    }
                },
            },
        }
        res = audit_text(json.dumps(spec), target="bfla.json", input_format="json")
        api035 = [f for f in res.findings if f.rule_id == "API035"]
        self.assertEqual(len(api035), 2)
        msgs = " ".join(f.message for f in api035)
        self.assertIn("/v1/admin/users", msgs)
        self.assertIn("/v1/internal/settings", msgs)
        self.assertNotIn("/v1/orders/{orderId}", msgs)
        self.assertNotIn("/v1/admin/safe", msgs)


class TestSwagger20Support(unittest.TestCase):
    def test_swagger_20_full_audit_and_discovery(self) -> None:
        swg_yaml = """swagger: "2.0"
info:
  title: Legacy Payments API
  version: "1.0.0"
host: pay.example.com
basePath: /v1
schemes:
  - http
securityDefinitions:
  basicAuth:
    type: basic
  apiKeyQuery:
    type: apiKey
    name: api_key
    in: query
  legacyOAuth:
    type: oauth2
    flow: implicit
    authorizationUrl: http://auth.example.com/oauth
    scopes:
      admin: Full access
definitions:
  UserResponse:
    type: object
    properties:
      id:
        type: string
      password_hash:
        type: string
  CreateUserInput:
    type: object
    properties:
      email:
        type: string
      role:
        type: string
paths:
  /users:
    post:
      summary: Create a legacy user
      parameters:
        - name: body
          in: body
          required: true
          schema:
            $ref: "#/definitions/CreateUserInput"
      responses:
        "201":
          description: Created
          schema:
            $ref: "#/definitions/UserResponse"
"""
        res = audit_text(swg_yaml, target="swagger.yaml", input_format="yaml")
        self.assertEqual(res.openapi_version, "2.0")
        self.assertEqual(res.operation_count, 1)
        ids = _ids(res.findings)
        for expected in ("API001", "API003", "API004", "API005", "API006", "API007", "API010", "API012", "API013", "API034"):
            self.assertIn(expected, ids, f"Expected {expected} on Swagger 2.0 spec")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "legacy-swagger.yaml"
            p.write_text(swg_yaml, encoding="utf-8")
            found = discover_spec_files([Path(td)])
            self.assertEqual([f.name for f in found], ["legacy-swagger.yaml"])


class TestFixMode(unittest.TestCase):
    def test_fix_mode_json_yaml_cli_and_mcp(self) -> None:
        raw_spec = {
            "openapi": "3.1.0",
            "info": {"title": "Fixable API", "version": "1.0.0"},
            "servers": [
                {"url": "http://api.example.com/v1"},
                {"url": "http://localhost:8080/v1"},
            ],
            "x-cors": {"allowOrigins": "*"},
            "security": [{"oauth": ["items:read"]}],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "http://auth.example.com/authorize",
                                "tokenUrl": "http://auth.example.com/token",
                                "scopes": {"items:read": "Read items"},
                            }
                        },
                    }
                }
            },
            "paths": {
                "/v1/items": {
                    "servers": [{"url": "http://items.example.com/v1"}],
                    "get": {
                        "summary": "List all catalog items",
                        "responses": {
                            "200": {
                                "description": "OK",
                                "headers": {
                                    "Access-Control-Allow-Origin": {
                                        "schema": {"type": "string", "default": "*"}
                                    }
                                },
                            },
                            "401": {"description": "Unauthorized"},
                        },
                    },
                }
            },
        }
        fres = apply_fixes(json.dumps(raw_spec, indent=2), target="api.json", input_format="json")
        self.assertTrue(fres.changes)
        self.assertIn("--- a/api.json", fres.diff)
        self.assertIn("+++ b/api.json", fres.diff)

        patched = json.loads(fres.patched_text)
        self.assertEqual(patched["servers"][0]["url"], "https://api.example.com/v1")
        # Localhost preserved
        self.assertEqual(patched["servers"][1]["url"], "http://localhost:8080/v1")
        self.assertEqual(patched["paths"]["/v1/items"]["servers"][0]["url"], "https://items.example.com/v1")
        self.assertIn("429", patched["paths"]["/v1/items"]["get"]["responses"])
        self.assertTrue(patched["paths"]["/v1/items"]["get"]["operationId"])
        self.assertNotEqual(patched["x-cors"]["allowOrigins"], "*")

        # Re-auditing patched spec eliminates API003 (error), API019, API022, API026, API034
        re_audit = audit_text(fres.patched_text, target="api.json", input_format="json")
        re_ids = _ids(re_audit.findings)
        for fixed_rule in ("API019", "API022", "API026", "API034"):
            self.assertNotIn(fixed_rule, re_ids)
        error_api003 = [f for f in re_audit.findings if f.rule_id == "API003" and f.severity == "error"]
        self.assertEqual(error_api003, [])

        # CLI --fix and --fix-out on YAML file
        with tempfile.TemporaryDirectory() as td:
            in_yaml = Path(td) / "in.yaml"
            out_yaml = Path(td) / "out.yaml"
            in_yaml.write_text(
                """openapi: "3.1.0"
info:
  title: YAML Fix Test
  version: "1.0.0"
servers:
  - url: http://yaml.example.com/v1
paths:
  /v1/ping:
    get:
      summary: Health check endpoint
      responses:
        "200":
          description: OK
""",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["audit", str(in_yaml), "--fix", "--fix-out", str(out_yaml)])
            self.assertEqual(rc, 0)
            self.assertIn("https://yaml.example.com/v1", buf.getvalue())
            self.assertTrue(out_yaml.is_file())
            re_yaml = audit_file(out_yaml)
            self.assertNotIn("API003", _ids(re_yaml.findings))
            self.assertNotIn("API019", _ids(re_yaml.findings))
            self.assertNotIn("API026", _ids(re_yaml.findings))

        # MCP fix_openapi_spec tool
        mcp_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "fix_openapi_spec",
                    "arguments": {"spec": json.dumps(raw_spec), "format": "json"},
                },
            }
        )
        assert mcp_resp is not None
        self.assertFalse(mcp_resp["result"]["isError"])
        payload = json.loads(mcp_resp["result"]["content"][0]["text"])
        self.assertGreater(len(payload["changes"]), 0)
        self.assertIn("https://api.example.com/v1", payload["patched"])


if __name__ == "__main__":
    unittest.main()
