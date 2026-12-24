"""Every SQL finding in short pieces of code, exactly: `(name, file, code, [(rule, line), …])`."""

from __future__ import annotations

import unittest
from typing import List, Tuple

from stack_helpers import edit_diff, new_file_diff, run_diff

RULES = ("REV-SQL", "REV-PAGINATION", "REV-LIKE")

NEW_FILES = [
    ("rollback in a sentence", "migrations/9_x.sql", "-- rollback was tested on staging\nDROP TABLE users;", [("REV-SQL-DESTRUCTIVE", 2)]),
    ("rollback as a heading", "migrations/9_x.sql", "ALTER TABLE u ADD COLUMN a INT;\n-- ---- Rollback: ----\nALTER TABLE u DROP COLUMN a;", []),
    ("Liquibase rollback of one change", "migrations/9_x.sql", "--changeset me:1\nCREATE TABLE a (id INT);\n--rollback DROP TABLE a;\n--changeset me:2\nDROP TABLE b;", [("REV-SQL-DESTRUCTIVE", 5)]),
    ("down as a word of the name", "migrations/0008_down_payment.sql", "DROP TABLE p;", [("REV-SQL-DESTRUCTIVE", 1)]),
    ("name that ends with the word down", "db/migrations/V7__slow_down.sql", "DROP TABLE p;", [("REV-SQL-DESTRUCTIVE", 1)]),
    ("down.sql", "migrations/2024_users/down.sql", "DROP TABLE p;", []),
    ("decoded value", "app/a.py", "cur.execute(f\"SELECT id FROM users WHERE name = '{unquote(name)}'\")", [("REV-SQL-INJECTION", 1)]),
    ("decoded value in Go", "internal/repo/q.go", "rows, err := db.Query(\"SELECT id FROM t WHERE n = '\" + html.UnescapeString(name) + \"'\")", [("REV-SQL-INJECTION", 1)]),
    ("escaped for a regular expression", "app/a.py", "cur.execute(f\"SELECT id FROM users WHERE name = '{re.escape(name)}'\")", [("REV-SQL-INJECTION", 1)]),
    ("quoted value", "internal/repo/q.go", 'rows, err := db.Query("SELECT id FROM t WHERE n = " + pq.QuoteLiteral(name))', []),
    ("each write is reported", "db/q.sql", "DELETE FROM tmp_a;\nDELETE FROM tmp_a;\nDELETE FROM users;\nUPDATE users SET a = 1;", [("REV-SQL-UNSAFE-WRITE", 1), ("REV-SQL-UNSAFE-WRITE", 3), ("REV-SQL-UNSAFE-WRITE", 4)]),
    ("query that starts with WITH", "app/a.py", 'q = f"""\nWITH t AS (SELECT id FROM a)\nSELECT * FROM t WHERE x = \'{x}\'\n"""', [("REV-SQL-INJECTION", 1)]),
    ("sqlc query for one row", "internal/repo/q.go", 'const getUser = `-- name: GetUser :one\nSELECT id FROM users\nWHERE id = $1 LIMIT 1\n`', []),
    ("sqlc list without an order", "internal/repo/q.go", 'const l = `-- name: ListUsers :many\nSELECT id FROM users\nLIMIT $1 OFFSET $2\n`', [("REV-PAGINATION", 3)]),
    ("parts added one by one, unique order", "internal/repo/q.go", 'q := "SELECT id FROM users WHERE a = $1"\nq += " ORDER BY created_at DESC, id DESC"\nq += " LIMIT $2"', []),
    ("parts added one by one, order with ties", "internal/repo/q.go", 'q := "SELECT id FROM users WHERE a = $1"\nq += " ORDER BY created_at DESC"\nq += " LIMIT $2"', [("REV-PAGINATION", 3)]),
    ("where after many columns", "db/q.sql", "UPDATE users\nSET a = 1,\n    b = 2,\n    c = 3,\n    d = 4,\n    e = 5,\n    f = 6,\n    g = 7\nWHERE id = $1;", []),
    ("where belongs to the next statement", "db/q.sql", "UPDATE users SET a = 1;\nSELECT 1 WHERE true;", [("REV-SQL-UNSAFE-WRITE", 1)]),
    ("upsert", "db/q.sql", "INSERT INTO t (a) VALUES (1)\nON CONFLICT (a) DO UPDATE\nSET a = excluded.a;", []),
    ("where added later", "internal/repo/q.go", 'q := "DELETE FROM users"\nif x {\n\tq += " WHERE id = $1"\n}', []),
    ("where in a variable", "internal/repo/q.go", 'q := "DELETE FROM users " + where', []),
    ("parts that the program wrote", "internal/repo/q.go", 'q := "SELECT " + cols + " FROM users " + where + " ORDER BY " + sort', []),
    ("same in a database call", "internal/repo/q.go", 'rows, err := db.Query("SELECT a FROM users " + where)', [("REV-SQL-INJECTION", 1)]),
    ("% in a value position", "app/a.py", 'q = "SELECT a FROM t WHERE n = \'%s\'" % name', [("REV-SQL-INJECTION", 1)]),
    ("% in a table position", "app/a.py", 'q = "SELECT a FROM %s" % table', []),
    ("value list", "src/a.ts", 'const q = "INSERT INTO t (a, b) VALUES (" + a + ", " + b + ")";', [("REV-SQL-INJECTION", 1)]),
    ("Java is not covered", "src/main/java/repository/A.java", 'String q = "SELECT a FROM t WHERE n = \'" + name + "\'";', []),
    ("delete without where in a call", "internal/repo/q.go", '_, err := db.Exec("DELETE FROM users")', [("REV-SQL-UNSAFE-WRITE", 1)]),
    ("order inside a window only", "db/q.sql", "SELECT id, ROW_NUMBER() OVER (PARTITION BY a ORDER BY id) FROM t LIMIT 10;", [("REV-PAGINATION", 1)]),
    ("window and outer order", "db/q.sql", "SELECT id, ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) FROM t ORDER BY c, id LIMIT 10;", []),
    ("limit in a subquery", "db/q.sql", "SELECT * FROM (SELECT id FROM t ORDER BY id LIMIT 5) x ORDER BY x.created_at;", []),
    ("quoted id in the order", "db/q.sql", 'SELECT "id" FROM t ORDER BY "createdAt" DESC, "id" DESC LIMIT 10;', []),
    ("constant prefix search", "db/q.sql", "SELECT id FROM t WHERE code LIKE 'A%';", []),
    ("parameter between wildcards", "db/q.sql", "SELECT id FROM t WHERE code LIKE '%' || $1 || '%';", [("REV-LIKE-ESCAPE", 1)]),
    ("wildcards around %s", "app/a.py", "cur.execute(\"SELECT id FROM t WHERE a LIKE '%%%s%%'\" % q)", [("REV-LIKE-ESCAPE", 1), ("REV-SQL-INJECTION", 1)]),
    ("one of two constants", "src/db/a.ts", "const q = `SELECT id FROM t ORDER BY name ${desc ? 'DESC' : 'ASC'}`;", []),
    ("template inside a template", "src/db/a.ts", "const q = `SELECT id FROM t ${w ? `WHERE x = '${y}'` : ''}`;", [("REV-SQL-INJECTION", 1)]),
    ("placeholder list under another name", "app/a.py", 'ph = ",".join(["%s"] * len(ids))\ncur.execute(f"SELECT id FROM t WHERE id IN ({ph})", ids)', [("REV-SQL-INJECTION", 2)]),
    ("placeholder list", "app/a.py", 'cur.execute(f"SELECT id FROM t WHERE id IN ({placeholders})", ids)', []),
    ("numbers only", "internal/a.go", 'q := fmt.Sprintf("SELECT id FROM t ORDER BY id LIMIT %d OFFSET %d", l, o)', []),
    ("table by Sprintf", "internal/a.go", 'q := fmt.Sprintf("SELECT id FROM %s WHERE id = $1", table)', [("REV-SQL-INJECTION", 1)]),
    ("quoted table, but raw name", "internal/a.go", 'q := fmt.Sprintf(\n\t"SELECT id FROM %s WHERE n = \'%s\'",\n\tpq.QuoteIdentifier(table),\n\tname,\n)', [("REV-SQL-INJECTION", 2)]),
    ("error text", "internal/a.go", 'return fmt.Errorf("SELECT from %s failed: %w", t, err)', []),
    ("log text", "internal/a.go", 'log.Printf("SELECT id FROM %s", t)', []),
    ("text for people", "src/a.tsx", 'const label = `Select ${n} items from ${x}`;', []),
    ("text for people, joined", "src/a.tsx", 'const label = "Select " + n + " items from " + x;', []),
    ("tag that binds values", "src/a.ts", 'await db.execute(sql`SELECT id FROM t WHERE id = ${id}`);', []),
    ("unsafe raw query", "src/a.ts", 'await prisma.$queryRawUnsafe(`SELECT id FROM t WHERE id = ${id}`);', [("REV-SQL-INJECTION", 1)]),
    ("arrow function", "src/a.ts", 'const q = (id: string) =>`SELECT id FROM t WHERE id = ${id}`;', [("REV-SQL-INJECTION", 1)]),
    ("no FROM, but in a database call", "app/a.py", 'cur.execute("SELECT set_config(\'" + k + "\')")', [("REV-SQL-INJECTION", 1)]),
    ("harmless changes of a table", "migrations/1.sql", "ALTER TABLE t ALTER COLUMN a SET DEFAULT 1;\nALTER TABLE t ALTER COLUMN b DROP NOT NULL;\nALTER TABLE t DROP CONSTRAINT x;\nDROP INDEX y;\nALTER TABLE t RENAME CONSTRAINT a TO b;", []),
    ("new type on the next line", "migrations/1.sql", "ALTER TABLE t\n  ALTER COLUMN a TYPE bigint;", [("REV-SQL-DESTRUCTIVE", 2)]),
    ("new type without COLUMN", "migrations/1.sql", "ALTER TABLE t ALTER a TYPE bigint;", [("REV-SQL-DESTRUCTIVE", 1)]),
    ("renamed table", "migrations/1.sql", "ALTER TABLE IF EXISTS t RENAME TO u;", [("REV-SQL-DESTRUCTIVE", 1)]),
    ("MySQL MODIFY", "migrations/1.sql", "ALTER TABLE t MODIFY COLUMN a BIGINT NOT NULL;", [("REV-SQL-DESTRUCTIVE", 1)]),
    ("TRUNCATE as a trigger event", "migrations/1.sql", "CREATE TRIGGER x BEFORE TRUNCATE ON t EXECUTE FUNCTION f();", []),
    ("DROP inside text", "migrations/1.sql", "INSERT INTO notes (t) VALUES ('please DROP TABLE; x');", [("REV-SQL-DESTRUCTIVE", 1)]),
    ("Django reverse SQL by name", "app/migrations/2_x.py", 'operations = [\n    migrations.RunSQL(\n        "CREATE TABLE a (id int)",\n        reverse_sql="DROP TABLE a",\n    ),\n]', []),
    ("Django reverse SQL by position", "app/migrations/2_x.py", 'operations = [\n    migrations.RunSQL("CREATE TABLE a (id int)", "DROP TABLE a"),\n]', []),
    ("Django drop", "app/migrations/2_x.py", 'operations = [\n    migrations.RunSQL("DROP TABLE a", migrations.RunSQL.noop),\n]', [("REV-SQL-DESTRUCTIVE", 2)]),
    ("Alembic nullable", "migrations/versions/1.py", 'def upgrade():\n    op.alter_column("t", "a", existing_type=sa.Integer(), nullable=True)', []),
    ("Sequelize down", "migrations/1.js", 'module.exports = {\n  up: async (qi, S) => {\n    await qi.addColumn("u", "a", S.TEXT);\n  },\n  down: async (qi) => {\n    await qi.removeColumn("u", "a");\n  },\n};', []),
    ("Sequelize up", "migrations/1.js", 'module.exports = {\n  async up(qi, S) {\n    await qi.removeColumn("u", "a");\n  },\n  async down(qi) {\n    await qi.addColumn("u", "a");\n  },\n};', [("REV-SQL-DESTRUCTIVE", 3)]),
    ("Knex down", "migrations/1.js", 'exports.up = function (knex) {\n  return knex.schema.createTable("u", (t) => t.increments());\n};\n\nexports.down = function (knex) {\n  return knex.schema.dropTable("u");\n};', []),
    ("TypeORM down", "src/migrations/1-x.ts", 'export class X implements MigrationInterface {\n  public async up(queryRunner: QueryRunner): Promise<void> {\n    await queryRunner.query(`ALTER TABLE "u" ADD "a" text`);\n  }\n\n  public async down(queryRunner: QueryRunner): Promise<void> {\n    await queryRunner.query(`ALTER TABLE "u" DROP COLUMN "a"`);\n  }\n}', []),
    ("TypeORM up", "src/migrations/1-x.ts", 'export class X implements MigrationInterface {\n  public async up(queryRunner: QueryRunner): Promise<void> {\n    await queryRunner.query(`ALTER TABLE "u" DROP COLUMN "a"`);\n  }\n}', [("REV-SQL-DESTRUCTIVE", 3)]),
    ("Rails down", "db/migrate/1_x.rb", "class X < ActiveRecord::Migration[7.1]\n  def up\n    add_column :u, :a, :string\n  end\n\n  def down\n    remove_column :u, :a\n  end\nend", []),
    ("Laravel up", "database/migrations/1_x.php", "return new class extends Migration {\n    public function up(): void\n    {\n        Schema::table('u', function (Blueprint $table) {\n            $table->dropColumn('a');\n        });\n    }\n\n    public function down(): void\n    {\n        Schema::dropIfExists('u');\n    }\n};", [("REV-SQL-DESTRUCTIVE", 5)]),
    ("query after a log call on one line", "app/a.py", 'log.info("x"); cur.execute(f"SELECT id FROM t WHERE a = \'{x}\'")', [("REV-SQL-INJECTION", 1)]),
    ("page after a log call on one line", "internal/repo/q.go", 'log.Println("x"); rows, _ := db.Query("SELECT id FROM t ORDER BY name LIMIT 5")', [("REV-PAGINATION", 1)]),
    ("semicolon in a text over two lines", "migrations/1.sql", "INSERT INTO n VALUES ('a;\nb'); DROP TABLE x;", [("REV-SQL-DESTRUCTIVE", 2)]),
    ("statement in a block comment", "migrations/1.sql", "/* before\nDROP TABLE x;\n*/ DROP TABLE y;", [("REV-SQL-DESTRUCTIVE", 3)]),
    ("downgrade written first", "migrations/versions/1.py", 'def downgrade():\n    op.drop_table("a")\n\n\ndef upgrade():\n    op.drop_table("b")', [("REV-SQL-DESTRUCTIVE", 6)]),
    ("up section after the down section", "migrations/1.sql", "-- +goose Down\nDROP TABLE a;\n-- +goose Up\nDROP TABLE b;", [("REV-SQL-DESTRUCTIVE", 4)]),
    ("foreign key actions", "db/q.sql", "CREATE TABLE a (b int REFERENCES c ON DELETE SET NULL ON UPDATE SET NULL);", []),
    ("row lock", "db/q.sql", "SELECT id FROM t WHERE id = $1 FOR UPDATE;", []),
    ("one row after an offset", "db/q.sql", "SELECT id FROM t LIMIT 1 OFFSET 5;", [("REV-PAGINATION", 1)]),
    ("MySQL offset", "db/q.sql", "SELECT id FROM t LIMIT 1, 5;", [("REV-PAGINATION", 1)]),
    ("limit added to an unknown query", "internal/repo/q.go", 'q += " LIMIT $2"', []),
    ("goose up", "migrations/1_x.go", 'func upX(tx *sql.Tx) error {\n\t_, err := tx.Exec(`ALTER TABLE u DROP COLUMN a`)\n\treturn err\n}\n\nfunc downX(tx *sql.Tx) error {\n\t_, err := tx.Exec(`DROP TABLE u`)\n\treturn err\n}', [("REV-SQL-DESTRUCTIVE", 2)]),
]

# Lines with `+` are new. The fourth part is the function that Git prints in the hunk header; the first line is line 10.
EDITS = [
    ("downgrade in the hunk header", "migrations/versions/1.py", '    op.add_column("a", x)\n+    op.drop_column("u", "a")', "def downgrade():", []),
    ("upgrade in the hunk header", "migrations/versions/1.py", '    op.add_column("a", x)\n+    op.drop_column("u", "a")', "def upgrade():", [("REV-SQL-DESTRUCTIVE", 11)]),
    ("other line of an old query", "app/a.py", 'cur.execute(f"""\n    SELECT id,\n+      name,\n    FROM users WHERE n = \'{x}\'\n""")', "", []),
    ("where below the change", "db/q.sql", "UPDATE users\n+SET a = 1\nWHERE id = 1;", "", []),
    ("statement goes on after the hunk", "db/q.sql", "SELECT 1;\n+UPDATE users SET a = 1,\n  b = 2,\n  c = 3,", "", []),
    ("second drop in an old ALTER", "migrations/1.sql", "ALTER TABLE t\n  DROP COLUMN a,\n+  DROP COLUMN b;", "", [("REV-SQL-DESTRUCTIVE", 12)]),
    ("second drop in an old call", "migrations/1.py", 'with op.batch_alter_table("t") as b: b.drop_column("a"); \\\n+    b.drop_column("c")', "def upgrade():", [("REV-SQL-DESTRUCTIVE", 11)]),
    ("new limit", "db/q.sql", "SELECT id\nFROM users\nORDER BY name\n+LIMIT $1;", "", [("REV-PAGINATION", 13)]),
    ("new order", "db/q.sql", "SELECT id\nFROM users\n+ORDER BY name\nLIMIT $1;", "", [("REV-PAGINATION", 12)]),
    ("new column in an old page", "db/q.sql", "SELECT id,\n+  name\nFROM users\nORDER BY name\nLIMIT $1;", "", []),
]


def sql_findings(diff: str) -> List[Tuple[str, int]]:
    return sorted((f["rule_id"], f["line"]) for f in run_diff(diff)[0] if f["rule_id"].startswith(RULES))


class SqlSampleTests(unittest.TestCase):
    def test_new_files(self) -> None:
        for name, filename, code, expected in NEW_FILES:
            with self.subTest(name):
                self.assertEqual(sql_findings(new_file_diff(filename, code.split("\n"))), expected)

    def test_edits(self) -> None:
        for name, filename, code, func, expected in EDITS:
            with self.subTest(name):
                self.assertEqual(sql_findings(edit_diff(filename, code.split("\n"), func=func)), expected)

    def test_a_file_named_down_is_the_way_back_when_its_other_half_is_there(self) -> None:
        down, up = (new_file_diff(f"migrations/sqls/7-pets-{way}.sql", [code]) for way, code in (("down", "DROP TABLE pets;"), ("up", "CREATE TABLE pets (id INT);")))
        self.assertEqual(sql_findings(down + up), [])
        self.assertEqual(sql_findings(down), [("REV-SQL-DESTRUCTIVE", 1)])

    def test_dismissing_one_write_does_not_hide_another(self) -> None:
        found, _ = run_diff(new_file_diff("db/q.sql", ["DELETE FROM tmp_a;", "DELETE FROM users;"]))
        titles = [f["title"] for f in found if f["rule_id"] == "REV-SQL-UNSAFE-WRITE"]
        self.assertEqual(titles, ["`DELETE FROM tmp_a` has no visible `WHERE` clause", "`DELETE FROM users` has no visible `WHERE` clause"])

    def test_writes_over_the_limit_are_counted(self) -> None:
        for count, left_out in ((5, ""), (7, " This file has more of them, in the lines 6, 7.")):
            found, _ = run_diff(new_file_diff("db/q.sql", [f"DELETE FROM tmp_{n};" for n in range(count)]))
            reasons = [f["why"].partition("every row in the table.")[2] for f in found if f["rule_id"] == "REV-SQL-UNSAFE-WRITE"]
            self.assertEqual(reasons, ["", "", "", "", left_out])


if __name__ == "__main__":
    unittest.main()
