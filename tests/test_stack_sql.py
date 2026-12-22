import time
import unittest

from stack_helpers import rule_ids, scan


class SqlInjectionProbe(unittest.TestCase):
    def test_python_fstring_sql_in_plain_handler_is_found(self):
        f = scan("app/handlers.py", ["def f(cur, uid):", '    cur.execute(f"SELECT * FROM users WHERE id = {uid}")'], only=("REV-SQL-INJECTION",))
        self.assertEqual(rule_ids(f), ["REV-SQL-INJECTION"])
        self.assertEqual(f[0]["line"], 2)

    def test_python_log_message_with_delete_from_is_not_sql(self):
        f = scan("app/repository/log.py", ["def f(bucket):", '    log.info(f"Failed to delete from {bucket}")'], only=("REV-SQL",))
        self.assertEqual(rule_ids(f), [])

    def test_go_error_message_is_not_sql(self):
        f = scan("internal/store/cache.go", ["package store", "func Del(k string) error {", '\treturn fmt.Errorf("failed to delete from %s", k)', "}"], only=("REV-SQL",))
        self.assertEqual(rule_ids(f), [])

    def test_go_sprintf_sql_is_found(self):
        f = scan("internal/store/q.go", ["package store", "func Q(id string) string {", '\treturn fmt.Sprintf("SELECT id FROM users WHERE name = \'%s\'", id)', "}"], only=("REV-SQL-INJECTION",))
        self.assertEqual(rule_ids(f), ["REV-SQL-INJECTION"])

    def test_ts_template_sql_is_found_and_toast_is_not(self):
        hit = scan("src/repositories/q.ts", ["export const q = (id: string) => db.query(`SELECT id FROM users WHERE id = ${id}`);"], only=("REV-SQL-INJECTION",))
        self.assertEqual(rule_ids(hit), ["REV-SQL-INJECTION"])
        miss = scan("src/store/cart.ts", ["export function rm(id: string) {", "  toast.error(`Could not delete from cart: ${id}`);", "}"], only=("REV-SQL-INJECTION",))
        self.assertEqual(rule_ids(miss), [])

    def test_heuristic_is_not_reported_as_proven_blocker(self):
        f = scan("app/handlers.py", ["def f(cur, uid):", '    cur.execute(f"SELECT * FROM users WHERE id = {uid}")'], only=("REV-SQL-INJECTION",))
        self.assertNotEqual(f[0]["severity"], "BLOCKER")
        self.assertNotEqual(f[0]["verification_status"], "PROVEN")
        self.assertLessEqual(f[0]["confidence"], 80)


class SqlRedos(unittest.TestCase):
    def _timed(self, fname, line):
        t = time.process_time()
        scan(fname, [line], only=("REV-SQL",))
        return time.process_time() - t

    def test_long_lines_stay_fast(self):
        n = 20000
        cases = [
            ("a.go", 'x := fmt.Sprintf("SELECT ' + "a " * n + 'FROM'),
            ("a.go", 'x := fmt.Sprintf("SELECT ' + "a FROM b " * (n // 8)),
            ("a.py", 'x = f"SELECT ' + "a " * n),
            ("a.py", 'x = f"INSERT INTO ' + "{x}" * (n // 3)),
            ("a.ts", "const x = `SELECT " + "a " * n),
            ("a.ts", "const x = `UPDATE t SET " + "${a}" * (n // 4)),
        ]
        for fname, line in cases:
            self.assertLess(self._timed(fname, line), 1.0, (fname, line[:40]))


class SqlDestructiveMigration(unittest.TestCase):
    def test_down_migration_is_not_blocker(self):
        f = scan("migrations/000012_add_users.down.sql", ["DROP TABLE IF EXISTS users;"], only=("REV-SQL-DESTRUCTIVE",))
        self.assertEqual([x for x in f if x["severity"] == "BLOCKER"], [])

    def test_goose_down_section_is_ignored(self):
        f = scan("db/migrations/20240101_add_col.sql", ["-- +goose Up", "ALTER TABLE users ADD COLUMN nick TEXT;", "-- +goose Down", "ALTER TABLE users DROP COLUMN nick;"], only=("REV-SQL-DESTRUCTIVE",))
        self.assertEqual(f, [])

    def test_sql_comment_is_ignored(self):
        f = scan("migrations/0003_note.sql", ["-- NOTE: we will DROP COLUMN legacy_id later", "ALTER TABLE users ADD COLUMN new_id BIGINT;"], only=("REV-SQL-DESTRUCTIVE",))
        self.assertEqual(f, [])

    def test_real_up_migration_drop_is_still_reported(self):
        f = scan("migrations/0005_drop.up.sql", ["ALTER TABLE users DROP COLUMN legacy_id;"], only=("REV-SQL-DESTRUCTIVE",))
        self.assertEqual(rule_ids(f), ["REV-SQL-DESTRUCTIVE"])
        self.assertNotEqual(f[0]["severity"], "BLOCKER")

    def test_block_comment_drop_is_ignored(self):
        f = scan("migrations/0006_c.sql", ["/* DROP TABLE old_users; */", "SELECT 1;"], only=("REV-SQL-DESTRUCTIVE",))
        self.assertEqual(f, [])


class SqlLikeCalibration(unittest.TestCase):
    def test_like_escape_is_not_critical_proven(self):
        f = scan("internal/repo/s.go", ["package repo", 'var q = "SELECT id FROM t WHERE name LIKE $1"'], only=("REV-LIKE-ESCAPE",))
        self.assertEqual(rule_ids(f), ["REV-LIKE-ESCAPE"])
        self.assertNotIn(f[0]["severity"], ("BLOCKER", "CRITICAL"))
        self.assertNotEqual(f[0]["verification_status"], "PROVEN")


if __name__ == "__main__":
    unittest.main()
