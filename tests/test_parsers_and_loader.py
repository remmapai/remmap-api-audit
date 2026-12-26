"""Unit tests for stdlib YAML parser, JSON line-mapper, and OpenAPI 3.0-3.2 loader."""

from __future__ import annotations

import json
import unittest

from remmap_api_audit.json_parser import parse_json_with_lines
from remmap_api_audit.loader import OpenAPILoadError, load_spec_text
from remmap_api_audit.yaml_parser import YAMLParseError, parse_yaml, parse_yaml_with_lines


class TestYAMLParser(unittest.TestCase):
    def test_block_mappings_and_sequences(self) -> None:
        doc = """
        openapi: "3.1.0"
        info:
          title: Demo API
          version: "1.0"
        servers:
          - url: https://api.example.com/v1
            description: Prod
          - url: https://staging.example.com/v1
        """
        data, lines = parse_yaml_with_lines(doc)
        self.assertEqual(data["openapi"], "3.1.0")
        self.assertEqual(data["info"]["title"], "Demo API")
        self.assertEqual(len(data["servers"]), 2)
        self.assertEqual(data["servers"][0]["description"], "Prod")
        self.assertEqual(lines["/openapi"], 2)
        self.assertEqual(lines["/servers/0/url"], 7)

    def test_flow_collections_single_and_multiline(self) -> None:
        doc = """
        tags: [alpha, beta, "gamma, delta"]
        nested: {a: 1, b: [true, false, null], c: {k: 'v''s'}}
        multiline: [
          first,
          {name: second, count: 42}
        ]
        """
        data = parse_yaml(doc)
        self.assertEqual(data["tags"], ["alpha", "beta", "gamma, delta"])
        self.assertEqual(data["nested"]["b"], [True, False, None])
        self.assertEqual(data["nested"]["c"]["k"], "v's")
        self.assertEqual(data["multiline"][1]["count"], 42)

    def test_block_scalars_literal_and_folded(self) -> None:
        doc = """
        lit: |
          line one
          line two
        lit_strip: |-
          exact
        folded: >
          hello
          world

          para two
        """
        data = parse_yaml(doc)
        self.assertEqual(data["lit"], "line one\nline two\n")
        self.assertEqual(data["lit_strip"], "exact")
        self.assertEqual(data["folded"], "hello world\npara two\n")

    def test_anchors_aliases_and_merge_keys(self) -> None:
        doc = """
        defaults: &def
          type: string
          maxLength: 64
        extra: &ext
          description: Shared field
        field:
          <<: [*def, *ext]
          maxLength: 128
        alias_copy: *def
        """
        data = parse_yaml(doc)
        self.assertEqual(data["field"]["type"], "string")
        self.assertEqual(data["field"]["description"], "Shared field")
        self.assertEqual(data["field"]["maxLength"], 128)
        self.assertEqual(data["alias_copy"]["maxLength"], 64)

    def test_undefined_alias_raises(self) -> None:
        with self.assertRaises(YAMLParseError):
            parse_yaml("a: *missing\n")

    def test_quoted_escapes_and_comments(self) -> None:
        doc = r"""
        %YAML 1.2
        ---
        # Leading comment
        msg: "hello\nworld # not a comment" # trailing comment
        single: 'keep # hash'
        num_int: 42
        num_float: 3.14
        empty_val: ~
        ...
        """
        data = parse_yaml(doc)
        self.assertEqual(data["msg"], "hello\nworld # not a comment")
        self.assertEqual(data["single"], "keep # hash")
        self.assertEqual(data["num_int"], 42)
        self.assertAlmostEqual(data["num_float"], 3.14)
        self.assertIsNone(data["empty_val"])

    def test_unterminated_flow_raises(self) -> None:
        with self.assertRaises(YAMLParseError):
            parse_yaml("arr: [1, 2\n")


class TestJSONParser(unittest.TestCase):
    def test_json_line_numbers(self) -> None:
        doc = json.dumps(
            {
                "openapi": "3.1.0",
                "servers": [{"url": "https://api.example.com/v1"}],
                "paths": {"/v1/items": {"get": {"operationId": "listItems"}}},
            },
            indent=2,
        )
        data, lines = parse_json_with_lines(doc)
        self.assertEqual(data["openapi"], "3.1.0")
        self.assertEqual(lines["/openapi"], 2)
        self.assertEqual(lines["/servers/0/url"], 5)
        self.assertEqual(lines["/paths/~1v1~1items/get/operationId"], 11)


class TestLoader(unittest.TestCase):
    def test_openapi_30_31_32_supported(self) -> None:
        for ver in ("3.0.3", "3.1.0", "3.2.0"):
            spec = load_spec_text(f'openapi: "{ver}"\ninfo:\n  title: T\n  version: "1"\npaths: {{}}\n')
            self.assertEqual(spec.openapi_version, ver)

    def test_swagger_20_supported_and_12_rejected(self) -> None:
        spec = load_spec_text('swagger: "2.0"\ninfo:\n  title: Legacy\n  version: "1"\npaths: {}\n')
        self.assertEqual(spec.openapi_version, "2.0")
        self.assertTrue(spec.is_swagger_20)
        with self.assertRaises(OpenAPILoadError) as ctx:
            load_spec_text('swagger: "1.2"\ninfo:\n  title: VeryOld\n  version: "1"\npaths: {}\n')
        self.assertIn("Swagger", str(ctx.exception))

    def test_unsupported_version_rejected(self) -> None:
        with self.assertRaises(OpenAPILoadError):
            load_spec_text('openapi: "4.0.0"\ninfo:\n  title: Future\npaths: {}\n')

    def test_local_ref_and_sibling_override(self) -> None:
        spec = load_spec_text(
            json.dumps(
                {
                    "openapi": "3.1.0",
                    "info": {"title": "Ref", "version": "1.0"},
                    "components": {
                        "schemas": {
                            "Base": {"type": "string", "maxLength": 10, "description": "base"}
                        }
                    },
                    "paths": {},
                }
            )
        )
        resolved = spec.deref({"$ref": "#/components/schemas/Base", "description": "override"})
        self.assertEqual(resolved["maxLength"], 10)
        self.assertEqual(resolved["description"], "override")

    def test_cyclic_ref_protection(self) -> None:
        spec = load_spec_text(
            json.dumps(
                {
                    "openapi": "3.1.0",
                    "info": {"title": "Cycle", "version": "1.0"},
                    "components": {
                        "schemas": {
                            "Node": {
                                "type": "object",
                                "properties": {"next": {"$ref": "#/components/schemas/Node"}},
                            },
                            "DirectCycle": {"$ref": "#/components/schemas/DirectCycle"},
                        }
                    },
                    "paths": {},
                }
            )
        )
        d = spec.deref({"$ref": "#/components/schemas/DirectCycle"})
        self.assertIn("__cyclic_ref__", d)


if __name__ == "__main__":
    unittest.main()
