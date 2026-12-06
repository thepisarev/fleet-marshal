from base64 import urlsafe_b64encode
import unittest

from fleet_marshal.scan_values import scan_unified_diff


class ModulePathScanTests(unittest.TestCase):
    def scan(self, line, path="src/App.tsx"):
        return scan_unified_diff(f"+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n", "result.patch")

    def test_local_import_and_export_paths_are_not_base64(self):
        for statement in ("import { X }", "export { X }"):
            for prefix in ("@/", "./", "../"):
                with self.subTest(statement=statement, prefix=prefix):
                    self.assertEqual([], self.scan(
                        f'{statement} from "{prefix}components/checkout/ExampleCheckoutPanel";'))

    def test_path_exception_is_not_a_line_or_file_allowlist(self):
        token = "A1b2C3d4" * 6
        userinfo = ":".join(("agent", "fixture-password"))
        lines = [
            f'const secret = "{token}";',
            f'import {{ X }} from "@/components/checkout/ExampleCheckoutPanel"; const secret = "{token}";',
            f'import {{ X }} from "@/components/{token}";',
            f'import {{ X }} from "@/components/checkout/ExampleCheckoutPanel"; // Bearer {token}',
            f'import {{ X }} from "https://{userinfo}@example.com/component";',
            'import { X } from "@/components/checkout/ExampleCheckoutPanel?token=abcdef";',
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertTrue(self.scan(line))
        self.assertTrue(self.scan(
            'import { X } from "@/components/checkout/ExampleCheckoutPanel";', "notes.txt"))

    def test_strong_secret_patterns_inside_module_paths_still_block(self):
        segments = (b'{"alg":"HS256"}', b'{"sub":"agent"}', b"fake-signature")
        token = ".".join(urlsafe_b64encode(part).decode().rstrip("=") for part in segments)
        findings = self.scan(f'import {{ X }} from "@/{token}";')
        self.assertEqual([finding.rule_id for finding in findings], ["jwt"])

    def test_fake_import_syntax_does_not_hide_encoded_values(self):
        value = "@/abcdefghi/jklmnopqr/stuvwxyz/ABCDEFGHIJKLMN"
        for line in (
            f'export const secret = "from \'{value}\'";',
            f'import /* from "{value}" */ X from "./safe";',
            f'const secret = "{value}";',
        ):
            with self.subTest(line=line):
                self.assertTrue(self.scan(line))


if __name__ == "__main__":
    unittest.main()
