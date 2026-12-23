import unittest
from pathlib import Path
from identity_preview_plan import classify, affected_packages, parse_packages, FULL


class PlanTest(unittest.TestCase):
    def test_docs_and_ci(self):
        self.assertEqual(classify(["clients/README.md", ".github/scripts/test_identity_preview_plan.py"]), dict(go_mode="none", web=False, windows=False, image=False))

    def test_preview_workflow_changes_rebuild_image(self):
        self.assertEqual(classify([".github/workflows/identity-preview.yml"]), FULL)

    def test_markdown_docs_do_not_expand_go_scope(self):
        self.assertEqual(classify(["docs/identity-combined-access.md"]), dict(go_mode="none", web=False, windows=False, image=False))
        self.assertEqual(classify(["docs/identity-combined-access.md", "internal/identity/mtls.go"]), dict(go_mode="affected", web=False, windows=True, image=True))
        self.assertEqual(classify(["docs/runtime-config.json"]), FULL)

    def test_windows(self):
        self.assertEqual(classify(["clients/windows/register-device.ps1"]), dict(go_mode="none", web=False, windows=True, image=False))

    def test_web(self):
        self.assertEqual(classify(["web/src/Foo.vue"]), dict(go_mode="none", web=True, windows=False, image=True))

    def test_locale(self):
        self.assertEqual(classify(["internal/i18n/locales/en.json.gz"]), dict(go_mode="locale", web=False, windows=False, image=True))

    def test_backend(self):
        self.assertEqual(classify(["internal/identity/token.go", "internal/i18n/locales/en.json.gz"]), dict(go_mode="affected", web=False, windows=True, image=True))

    def test_unknown_or_full(self):
        for p in ["go.mod", "go.sum", "Dockerfile", "modules.json", "internal/foo/template.html"]:
            self.assertEqual(classify([p]), FULL)
        self.assertEqual(classify([], full=True), FULL)

    def test_reverse_dependencies_and_test_imports(self):
        root = Path("/repo")
        packages = [
            {"Dir": "/repo/internal/a", "ImportPath": "m/a"},
            {"Dir": "/repo/internal/b", "ImportPath": "m/b", "Imports": ["m/a"]},
            {"Dir": "/repo/internal/c", "ImportPath": "m/c", "TestImports": ["m/b"]},
            {"Dir": "/repo/internal/d", "ImportPath": "m/d", "XTestImports": ["m/a"]},
            {"Dir": "/repo/internal/e", "ImportPath": "m/e"},
            {"Dir": "/repo/internal/i18n", "ImportPath": "m/i18n"},
        ]
        self.assertEqual(affected_packages(packages, ["internal/a/x.go"], root), ["m/a", "m/b", "m/c", "m/d", "m/i18n"])
        self.assertEqual(affected_packages(packages, ["internal/deleted/old.go"], root), ["./..."])

    def test_json_stream(self):
        self.assertEqual(parse_packages('{"Dir":"a"}\n{"Dir":"b"}\n'), [{"Dir":"a"}, {"Dir":"b"}])


if __name__ == "__main__":
    unittest.main()
