"""Which review layer a file belongs to. A file in L7 ("Tests & Docs") gets the least attention."""
import unittest

from core import diff_slicer, rk_common as rk
from security_test_support import RULES
from stack_helpers import new_file_diff

LAYERS = {
    # Deployment and CI
    "deploy/api.yaml": "L2",
    "deploy/overlays/prod/patch.yml": "L2",
    "charts/api/templates/_helpers.tpl": "L2",
    "charts/api/values.yaml": "L2",
    "build/api.Dockerfile": "L2",
    "nginx/nginx.conf": "L2",
    "docker/conf.d/site.conf": "L2",
    ".gitlab-ci.yml": "L2",
    "Jenkinsfile": "L2",
    ".circleci/config.yml": "L2",
    # Migrations of common frameworks
    "db/migrate/20260101_drop_users.rb": "L0",
    "app/migrations/0002_drop.py": "L0",
    "src/migrations/1700000000-drop.ts": "L0",
    "migrations/0002_drop.test.js": "L0",
    # Below a test folder they never reach a real database
    "packages/pgvector/test/migrations/indexes.integration.test.ts": "L7",
    "app/tests/migrations/0001_initial.py": "L7",
    "tests/fixtures/schema.sql": "L7",
    # Not deployment
    "deploy/README.md": "L7",
    "tests/deploy/api.yaml": "L7",
    "deploy/run.py": "L3",
    "locales/vi.yaml": "L7",
}

# A repository with the role "backend", in the layout of NestJS: the name of the file tells the layer, not the folder.
NEST_BACKEND = {
    "src/main.ts": "L3",
    "src/modules/refund/refund.service.ts": "L3",
    "src/modules/refund/refund.repository.ts": "L4",
    "src/modules/refund/refund.entity.ts": "L4",
    "src/modules/refund/refund.controller.ts": "L5",
    "src/modules/refund/dto/create-refund.dto.ts": "L5",
    "src/common/guards/roles.guard.ts": "L2",
    "src/modules/refund/refund.service.spec.ts": "L7",
}


class LayerTests(unittest.TestCase):
    def test_layer_follows_the_path(self) -> None:
        for filename, layer in LAYERS.items():
            with self.subTest(filename):
                self.assertEqual(rk.classify_file_layer(filename, RULES)["id"], layer)

    def test_typescript_of_a_backend_is_code(self) -> None:
        rules = {**RULES, "repos": [{"name": "api", "role": "backend"}]}
        for filename, layer in NEST_BACKEND.items():
            with self.subTest(filename):
                self.assertEqual(rk.classify_file_layer(filename, rules, repo="api")["id"], layer)

    def test_a_kubernetes_object_is_delivery_config_in_any_folder(self) -> None:
        for lines, layer in ((["apiVersion: v1", "kind: Pod"], "L2"), (["kind: Pod", "apiVersion: v1"], "L2"), (["title: Hello", "kind: news"], "L7")):
            pr = {"repo": "api", "number": 1, "id": "api#1", "title": "t"}
            sliced = diff_slicer.slice_diff_texts([(pr, new_file_diff("ops/api.yaml", lines))], RULES)
            self.assertEqual(sliced["logic_files"][0]["layer_id"], layer, lines)


if __name__ == "__main__":
    unittest.main()
