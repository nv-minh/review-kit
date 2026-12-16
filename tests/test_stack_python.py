import unittest

from stack_helpers import rule_ids, scan

UNSAFE = ("PY-UNSAFE-EXEC",)


class PythonUnsafeExec(unittest.TestCase):
    def assertFlags(self, line):
        f = scan("app/service.py", ["def f(data, args, cmd):", "    " + line], only=UNSAFE)
        self.assertEqual(rule_ids(f), ["PY-UNSAFE-EXEC"], line)
        return f[0]

    def assertClean(self, line):
        f = scan("app/service.py", ["def f(model, session, data, args, cmd):", "    " + line], only=UNSAFE)
        self.assertEqual(rule_ids(f), [], line)

    def test_method_named_eval_or_exec_is_not_dynamic_execution(self):
        self.assertClean("model.eval()")
        self.assertClean("session.exec(select(Hero))")
        self.assertClean("results = await db.exec(stmt)")

    def test_yaml_load_with_safe_loader_is_clean(self):
        self.assertClean("cfg = yaml.load(open(path), Loader=yaml.SafeLoader)")
        self.assertClean("cfg = yaml.load(stream, yaml.CSafeLoader)")

    def test_yaml_load_without_safe_loader_is_flagged(self):
        self.assertFlags("cfg = yaml.load(stream)")
        self.assertFlags("cfg = yaml.load(open(path), Loader=yaml.FullLoader)")

    def test_bare_eval_exec_and_pickle_are_flagged(self):
        self.assertFlags("eval(cmd)")
        self.assertFlags("exec(cmd)")
        self.assertFlags("obj = pickle.loads(data)")

    def test_shell_true_with_nested_parentheses_is_flagged(self):
        self.assertFlags('out = subprocess.check_output(" ".join(args), shell=True)')

    def test_shell_true_on_a_continuation_line_is_flagged(self):
        f = scan("app/service.py", ["def f(cmd):", "    subprocess.run(", "        cmd,", "        shell=True,", "    )"], only=UNSAFE)
        self.assertEqual(rule_ids(f), ["PY-UNSAFE-EXEC"])

    def test_list_argument_subprocess_is_clean(self):
        self.assertClean("subprocess.run(['ls', '-l'], check=True)")

    def test_textual_match_is_not_a_proven_blocker(self):
        f = self.assertFlags("eval(cmd)")
        self.assertEqual(f["severity"], "HIGH")
        self.assertNotEqual(f["verification_status"], "PROVEN")
        self.assertLessEqual(f["confidence"], 80)


if __name__ == "__main__":
    unittest.main()
