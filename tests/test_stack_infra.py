import unittest

from stack_helpers import rule_ids, run_diff, scan

TF = ("INFRA-TF-PUBLIC-CIDR",)


def sg(ingress_cidr, port=22, egress=True, proto="tcp", to_port=None):
    lines = [
        'resource "aws_security_group" "main" {',
        "  ingress {",
        f"    from_port   = {port}",
        f"    to_port     = {port if to_port is None else to_port}",
        f'    protocol    = "{proto}"',
        f'    cidr_blocks = ["{ingress_cidr}"]',
        "  }",
    ]
    if egress:
        lines += [
            "  egress {",
            "    from_port   = 0",
            "    to_port     = 0",
            '    protocol    = "-1"',
            '    cidr_blocks = ["0.0.0.0/0"]',
            "  }",
        ]
    lines.append("}")
    return lines


class TerraformPublicCidr(unittest.TestCase):
    def test_restricted_ingress_with_open_egress_is_clean(self):
        self.assertEqual(rule_ids(scan("infra/sg.tf", sg("10.0.0.0/8", 5432), only=TF)), [])

    def test_public_ssh_ingress_is_flagged_and_not_critical_proven(self):
        f = scan("infra/sg.tf", sg("0.0.0.0/0", 22), only=TF)
        self.assertEqual(rule_ids(f), ["INFRA-TF-PUBLIC-CIDR"])
        self.assertEqual(f[0]["line"], 6)
        self.assertEqual(f[0]["severity"], "HIGH")
        self.assertLessEqual(f[0]["confidence"], 80)

    def test_all_ports_range_open_to_world_is_flagged(self):
        f = scan("infra/sg.tf", sg("0.0.0.0/0", 0, to_port=65535), only=TF)
        self.assertEqual(rule_ids(f), ["INFRA-TF-PUBLIC-CIDR"])

    def test_all_protocol_ingress_open_to_world_is_flagged(self):
        f = scan("infra/sg.tf", sg("0.0.0.0/0", 0, proto="-1"), only=TF)
        self.assertEqual(rule_ids(f), ["INFRA-TF-PUBLIC-CIDR"])

    def test_public_web_port_is_not_sensitive(self):
        self.assertEqual(rule_ids(scan("infra/sg.tf", sg("0.0.0.0/0", 443), only=TF)), [])

    def test_ipv6_public_database_ingress_is_flagged(self):
        lines = [
            'resource "aws_security_group" "db" {',
            "  ingress {",
            "    from_port        = 5432",
            "    to_port          = 5432",
            '    protocol         = "tcp"',
            '    ipv6_cidr_blocks = ["::/0"]',
            "  }",
            "}",
        ]
        self.assertEqual(rule_ids(scan("infra/db.tf", lines, only=TF)), ["INFRA-TF-PUBLIC-CIDR"])

    def test_security_group_rule_resource_direction_is_respected(self):
        def rule(direction):
            return [
                'resource "aws_security_group_rule" "r" {',
                f'  type        = "{direction}"',
                "  from_port   = 22",
                "  to_port     = 22",
                '  protocol    = "tcp"',
                '  cidr_blocks = ["0.0.0.0/0"]',
                "}",
            ]

        self.assertEqual(rule_ids(scan("infra/r.tf", rule("ingress"), only=TF)), ["INFRA-TF-PUBLIC-CIDR"])
        self.assertEqual(rule_ids(scan("infra/r.tf", rule("egress"), only=TF)), [])

    def test_changed_cidr_line_with_port_lines_as_context(self):
        diff = (
            "diff --git a/infra/sg3.tf b/infra/sg3.tf\n--- a/infra/sg3.tf\n+++ b/infra/sg3.tf\n"
            "@@ -1,8 +1,8 @@\n"
            ' resource "aws_security_group" "db" {\n   ingress {\n     from_port   = 5432\n'
            '     to_port     = 5432\n     protocol    = "tcp"\n'
            '-    cidr_blocks = ["10.0.0.0/8"]\n+    cidr_blocks = ["0.0.0.0/0"]\n   }\n }\n'
        )
        findings, _ = run_diff(diff)
        self.assertEqual(rule_ids([f for f in findings if f["rule_id"] in TF]), ["INFRA-TF-PUBLIC-CIDR"])


GHA = (
    "on: pull_request",
    "jobs:",
    "  a:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    '      - run: echo "${{ github.event.pull_request.title }}"',
)


class GithubActionsInjection(unittest.TestCase):
    def test_flagged_but_not_reported_as_proven_blocker(self):
        f = scan(".github/workflows/ci.yml", list(GHA), only=("INFRA-GHA-INJECTION",))
        self.assertEqual(rule_ids(f), ["INFRA-GHA-INJECTION"])
        self.assertEqual(f[0]["severity"], "HIGH")
        self.assertNotEqual(f[0]["verification_status"], "PROVEN")
        self.assertLessEqual(f[0]["confidence"], 80)

    def test_env_indirection_is_clean(self):
        lines = list(GHA[:-1]) + ["      - env:", "          TITLE: ${{ github.event.pull_request.title }}", '        run: echo "$TITLE"']
        self.assertEqual(rule_ids(scan(".github/workflows/ci.yml", lines, only=("INFRA-GHA-INJECTION",))), [])


    def test_env_declared_after_run_in_same_step_is_clean(self):
        lines = list(GHA[:-1]) + ["      - run: echo \"$TITLE\"", "        env:", "          TITLE: ${{ github.event.pull_request.title }}"]
        self.assertEqual(rule_ids(scan(".github/workflows/ci.yml", lines, only=("INFRA-GHA-INJECTION",))), [])

    def test_multiline_run_block_is_flagged(self):
        lines = list(GHA[:-1]) + ["      - run: |", "          echo start", "          echo ${{ github.head_ref }}"]
        self.assertEqual(rule_ids(scan(".github/workflows/ci.yml", lines, only=("INFRA-GHA-INJECTION",))), ["INFRA-GHA-INJECTION"])


class InfraFileRecognition(unittest.TestCase):
    def test_containerfile_is_treated_as_dockerfile(self):
        f = scan("build/Containerfile", ["FROM node:latest", "USER root"], only=("INFRA-DOCKER",))
        self.assertIn("INFRA-DOCKER-LATEST", rule_ids(f))

    def test_manifests_directory_yaml_is_treated_as_kubernetes(self):
        lines = ["apiVersion: apps/v1", "kind: Deployment", "spec:", "  template:", "    spec:", "      containers:", "        - name: a", "          securityContext:", "            privileged: true"]
        f = scan("manifests/deployment.yaml", lines, only=("INFRA-K8S",))
        self.assertEqual(rule_ids(f), ["INFRA-K8S-PRIVILEGED"])


if __name__ == "__main__":
    unittest.main()
