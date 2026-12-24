"""One table of code that must stay quiet and one of code that must be reported, for the deterministic rules.

A row is `(name, file, code, rule)`; a risky row also has the line of the finding. In the `_EDITS` tables, lines that
start with `+` are added and the other lines are unchanged code around them.
"""

from __future__ import annotations

import unittest
from textwrap import dedent

from core import diff_slicer, rk_common as rk
from core.secret_patterns import redact
from packs.stacks import ProbeContext, proto_grpc
from security_test_support import AWS_KEY, RULES
from stack_helpers import edit_diff, new_file_diff, run_diff

FLOW = ".github/workflows/ci.yml"
KEY = "q7Zr9Lx2Vb8Nw4Kt6Hp3Js5Gd1Fm0YaEcXu"
AWS_SECRET = "kWcrlUX5JEDGM8LtmEENI1aVmYvHNif5zB2d9pct"
# Assembled here so that scanners do not flag this file.
PGP_KEY = "-----BEGIN PGP PRIVATE KEY " + "BLOCK-----"
PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"
KEY_HEADER_CHECK = f'if (pem.indexOf("{PEM_HEADER}") !== 0) {{\n  throw new TypeError("not a key")\n}}'
KEY_HEADER_REGEX = f"const re = /(?<key>{PEM_HEADER}.*?-----END)/s;"
GOOGLE_KEY = "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"

PASSWORD = "Tr0ub4dor&3xK"

SAFE = [
    ("path under the name secret", "src/a.ts", 'const routes = { secret: "/Api/v1/secret1" };', "SEC-HIGH-ENTROPY-SECRET"),
    ("class name", "src/a.ts", 'const accessToken = "AccessTokenProvider2FactoryService";', "SEC-HIGH-ENTROPY-SECRET"),
    ("typed option", "src/a.ts", 'function f(password: string, token = "Header-Token2-Name") {}', "SEC-HIGH-ENTROPY-SECRET"),
    ("name of an environment variable", "app/a.py", 'token = os.getenv("API_TOKEN", "")\nnames = ["access_token", "Refresh_token2"]', "SEC-HIGH-ENTROPY-SECRET"),
    ("password in the URL of an example", "src/a.ts", 'const url = "https://user:Passw0rdX@example.com/x";', "SEC-CONN-STRING"),
    ("password of a URL from a variable", "src/a.ts", "const url = `https://${user}:${password}@nexus.acme.io/x`;", "SEC-CONN-STRING"),
    ("time and an address in a URL", "src/a.ts", 'const url = "https://maps.acme.io:8443/@48.85,2.29";', "SEC-CONN-STRING"),
    ("wget only prints", "Dockerfile", "FROM alpine:3.20\nRUN wget -qO- https://example.org/version > version && chmod +x tool", "SEC-UNVERIFIED-BINARY-DL"),
    ("printed install hint", "scripts/a.sh", """echo "Install with: curl -fsSL https://example.org/i.sh | sh\"""", "SEC-UNVERIFIED-BINARY-DL"),
    ("quotes doubled by hand", "src/a.ts", """db.query(`SELECT id FROM users WHERE name = '${name.replace(/'/g, "''")}'`)""", "REV-SQL-INJECTION"),
    ("quotes doubled by hand in python", "app/a.py", """cur.execute("SELECT id FROM users WHERE name = '" + name.replace("'", "''") + "'")""", "REV-SQL-INJECTION"),
    ("websocket handshake in a function with many options", "app/a.py", "async def connect(\n    self,\n    url,\n    auth=None,\n):\n    return hashlib.sha1(handshake + WS_KEY).digest()", "SEC-WEAK-CRYPTO"),
    ("key header as a pattern", "src/a.ts", KEY_HEADER_CHECK, "SEC-HARDCODED-SECRET"),
    ("key header in a regex", "src/a.ts", KEY_HEADER_REGEX, "SEC-HARDCODED-SECRET"),
    ("curl only asks for the redirect", "scripts/a.sh", "url=$(curl -sL -o /dev/null -w '%{url_effective}' https://example.org/latest)\nchmod +x tool", "SEC-UNVERIFIED-BINARY-DL"),
    ("curl to stdout", "Dockerfile", "FROM alpine:3.20\nRUN curl -sSL -o - https://example.org/v > version && chmod +x tool", "SEC-UNVERIFIED-BINARY-DL"),
    ("verify is an option of another call", "app/a.py", "jwt.decode(token, key, verify=False)\nload(verify=False, body=requests.get(url, timeout=5))", "SEC-TLS-VERIFY-DISABLED"),
    ("Node switch stays on", ".env.production", "NODE_TLS_REJECT_UNAUTHORIZED=1", "SEC-TLS-VERIFY-DISABLED"),
    ("credentials belong to another handler", "src/h.ts", 'res.set("Access-Control-Allow-Origin", "*");\n' + "next();\n" * 16 + 'res.set("Access-Control-Allow-Credentials", "true");', "SEC-CORS-WILDCARD-CREDS"),
    ("open origin without credentials", "app/main.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)', "SEC-CORS-WILDCARD-CREDS"),
    ("exec of a regular expression", "src/a.ts", 'const m = re.exec("a" + x);\nconst n = exec("a" + x);', "SEC-CMD-INJECTION"),
    ("static script joined from parts", "src/a.ts", 'import cp from "child_process";\ncp.execSync("git status " + "--short");', "SEC-CMD-INJECTION"),
    ("words about a password", "app/a.py", 'logger.info("password changed for %s", user.id)', "SEC-PII-IN-LOGS"),
    ("whether there is a password", "src/a.ts", "logger.info('auth', !!password);", "SEC-PII-IN-LOGS"),
    ("trusted registries", "yarn.lock", 'resolved "https://registry.yarnpkg.com/x/-/x-1.0.0.tgz#abc"', "SEC-LOCKFILE-TAMPER"),
    # SQL
    ("one row by a unique column", "db/users.sql", "SELECT id FROM users WHERE email = $1 LIMIT 1;", "REV-PAGINATION"),
    ("latest row", "db/users.sql", "SELECT id FROM users\nORDER BY created_at DESC\nLIMIT 1;", "REV-PAGINATION"),
    ("tiebreaker on its own line", "db/users.sql", "SELECT id FROM users\nORDER BY\n  created_at DESC,\n  id DESC\nLIMIT $1;", "REV-PAGINATION"),
    ("the other query has no page", "db/users.sql", "SELECT id FROM users ORDER BY name;\nSELECT id FROM users ORDER BY id LIMIT 10;", "REV-PAGINATION"),
    ("prose about limits", "internal/repo/a.go", 'const q = "SELECT 1"\n\n// comment\nvar e = errors.New("rate limit exceeded")', "REV-PAGINATION"),
    ("typed Prisma tag", "src/db/users.ts", "return prisma.$queryRaw<User[]>`SELECT id FROM users WHERE id = ${id}`;", "REV-SQL-INJECTION"),
    ("typed Kysely tag", "src/db/users.ts", "return sql<{ id: string }>`SELECT id FROM users WHERE id = ${id}`.execute(db);", "REV-SQL-INJECTION"),
    ("table name is a constant", "app/db.py", 'cur.execute(f"SELECT id FROM {TABLE} WHERE id = %s", (uid,))', "REV-SQL-INJECTION"),
    ("static text over several lines", "app/db.py", 'cur.execute(\n    "SELECT id FROM users "\n    "WHERE id = %s",\n    (uid,),\n)', "REV-SQL-INJECTION"),
    ("static concatenation", "src/db/users.ts", 'db.query("SELECT id FROM users " +\n  "WHERE id = $1", [id]);', "REV-SQL-INJECTION"),
    ("drop in downgrade", "migrations/versions/1_x.py", 'def upgrade():\n    op.add_column("users", sa.Column("age"))\n\n\ndef downgrade():\n    op.drop_column("users", "age")', "REV-SQL-DESTRUCTIVE"),
    ("drop in down()", "src/migrations/1-x.ts", 'export class X {\n  async up(q) {\n    await q.addColumn("users", c);\n  }\n  async down(q) {\n    await q.dropColumn("users", "age");\n  }\n}', "REV-SQL-DESTRUCTIVE"),
    # Commands
    ("constant with quotes", "internal/a.go", "cmd := exec.Command(\"sh\", \"-c\", \"ps aux | grep 'nginx' | wc -l\")", "SEC-CMD-INJECTION"),
    ("constant, gofmt spacing", "internal/a.go", 'cmd := exec.CommandContext(ctx, "sh", "-c", "ps aux | wc -l")', "SEC-CMD-INJECTION"),
    ("constant over several lines", "internal/a.go", 'cmd := exec.Command(\n\t"/bin/sh", "-c",\n\t`ps aux`,\n)', "SEC-CMD-INJECTION"),
    # Links, HTTP and logs
    ("noreferrer implies noopener", "src/A.tsx", 'export const A = () => <a href="https://x.y" target="_blank" rel="noreferrer">x</a>;', "FE-TARGET-BLANK"),
    ("rel some lines below", "src/A.tsx", '<a\n  target="_blank"\n  href={url}\n  title="x"\n  className="y"\n  rel="noopener noreferrer"\n>', "FE-TARGET-BLANK"),
    ("timeout at the end of a long call", "app/a.py", "r = requests.post(\n    url,\n    json=body,\n    headers=headers,\n    params=params,\n    auth=auth,\n    cookies=cookies,\n    timeout=5,\n)", "PY-REQUESTS-NO-TIMEOUT"),
    ("length of a password", "src/a.ts", "logger.debug(`len ${password.length}`);", "SEC-PII-IN-LOGS"),
    # Guards that name what they block
    ("metadata address in a block list", "src/ssrf.ts", "const BLOCKED_HOSTS = [\n  'localhost',\n  '169.254.169.254',\n  'metadata.google.internal',\n];", "SEC-SSRF-RISK"),
    ("metadata address is compared", "app/net.py", 'if host == "169.254.169.254":\n    raise ValueError(host)', "SEC-SSRF-RISK"),
    # Hashes that are not about credentials
    ("cache key near auth code", "app/a.py", "key = hashlib.md5(url.encode()).hexdigest()\nauth = get_auth()", "SEC-WEAK-CRYPTO"),
    ("checksum near a session", "app/a.py", "session = boto3.Session()\netag = hashlib.md5(body).hexdigest()", "SEC-WEAK-CRYPTO"),
    # Names and labels that are not credentials
    ("header name", "src/a.ts", "const TOKEN = 'X-CSRF-Token-Header1';", "SEC-HIGH-ENTROPY-SECRET"),
    ("event name", "src/events.ts", "export const PASSWORD = 'user/password-Reset.v2';", "SEC-HIGH-ENTROPY-SECRET"),
    ("secret reference", "k8s/d.yaml", "password:\n  secretKeyRef:\n    name: Db-Credentials-V1", "SEC-HIGH-ENTROPY-SECRET"),
    ("values from the environment", "docker-compose.yml", "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\nJWT_SECRET: '{{ vault_jwt_secret }}'", "SEC-HIGH-ENTROPY-SECRET"),
    ("encrypted values", "config/prod.yaml", "password: ENC[AES256_GCM,data:Zx9Qw3Er5Ty7,iv:abc]\ntoken: vault:secret/data/App1#Token", "SEC-HIGH-ENTROPY-SECRET"),
    ("a variable in a script", "app/a.py", "password = getPassword1(user.Name)\ntoken = Config2.fromFile", "SEC-HIGH-ENTROPY-SECRET"),
    ("sample env file", ".env.example", "DB_PASSWORD=Passw0rd!dev", "SEC-HIGH-ENTROPY-SECRET"),
    # Workflows
    ("env below run", FLOW, 'steps:\n  - run: ./deploy.sh "$TARGET"\n    env:\n      TARGET: ${{ inputs.target }}', "SEC-GHA-INPUT-INJECTION"),
    ("env below a script", FLOW, 'steps:\n  - run: |\n      ./deploy.sh "$TARGET"\n    env:\n      TARGET: ${{ inputs.target }}', "SEC-GHA-INPUT-INJECTION"),
    ("branch only names the group", FLOW, "on:\n  pull_request_target:\nconcurrency:\n  group: label-${{ github.head_ref }}\njobs:\n  a:\n    steps:\n      - uses: actions/labeler@v5", "SEC-GHA-PWN-REQUEST"),
    ("status without checkout", FLOW, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: ./status.sh\n        env:\n          SHA: ${{ github.event.pull_request.head.sha }}", "SEC-GHA-PWN-REQUEST"),
    # Lockfiles
    ("funding link", "package-lock.json", '"node_modules/x": {\n  "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",\n  "funding": {\n    "url": "https://opencollective.com/x"\n  }\n}', "SEC-LOCKFILE-TAMPER"),
]

RISKY = [
    ("code after a comment", "src/a.ts", "import { exec } from 'child_process';\n/**/ exec(`rm ${name}`);", "SEC-CMD-INJECTION", 2),
    ("password after a comment", "src/a.ts", f'/* db */ const password = "{PASSWORD}";', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("private field", "src/a.ts", f'class A {{\n  #password = "{PASSWORD}";\n}}', "SEC-HIGH-ENTROPY-SECRET", 2),
    ("option on its own line", "deploy.sh", f'mysqldump \\\n  --password="{PASSWORD}" shop', "SEC-HIGH-ENTROPY-SECRET", 2),
    ("typed constant", "src/a.ts", f'const dbPassword: string = "{PASSWORD}";', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("typed Go constant", "internal/a.go", f'const apiKey string = "{KEY}"', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("optional type", "app/a.py", f'password: Optional[str] = "{PASSWORD}"', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("fallback of an environment variable", "src/a.ts", f'const pw = process.env.DB_PASSWORD || "{PASSWORD}";', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("fallback of an environment variable in Python", "app/a.py", f'pw = os.environ.get("DB_PASSWORD") or "{PASSWORD}"', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("default of an environment variable", "app/a.py", f'pw = os.getenv("DB_PASSWORD", "{PASSWORD}")', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("password in a URL", "src/a.ts", 'const url = "https://deploy:Tr0ub4dor3xK@nexus.acme.io/x";', "SEC-CONN-STRING", 1),
    # SQL
    ("f-string over several lines", "app/db.py", 'cur.execute(f"""\n    SELECT id\n    FROM users\n    WHERE name = \'{name}\'\n""")', "REV-SQL-INJECTION", 1),
    ("adjacent strings", "app/db.py", 'cur.execute(\n    "SELECT id FROM users "\n    f"WHERE name = \'{name}\'"\n)', "REV-SQL-INJECTION", 2),
    ("formatted later", "app/db.py", 'q = """\nSELECT id FROM users\nWHERE name = \'{}\'\n""".format(name)', "REV-SQL-INJECTION", 1),
    ("TypeScript concatenation", "src/db/users.ts", 'return db.query("SELECT id FROM users WHERE name = \'" + name + "\'");', "REV-SQL-INJECTION", 1),
    ("concatenation over several lines", "src/db/users.ts", 'const sql = "SELECT id FROM users " +\n  "WHERE name = \'" + name + "\'";', "REV-SQL-INJECTION", 1),
    ("template over several lines", "src/db/users.ts", "const rows = await db.query(`\n  SELECT id\n  FROM users\n  WHERE name = '${name}'\n`);", "REV-SQL-INJECTION", 1),
    ("raw string over several lines", "internal/repo/a.go", 'q := fmt.Sprintf(`\n\tSELECT id\n\tFROM users\n\tWHERE name = \'%s\'`, name)', "REV-SQL-INJECTION", 1),
    ("second query of a file", "db/users.sql", "SELECT id FROM users ORDER BY id LIMIT 10;\nSELECT id FROM users ORDER BY name LIMIT 10;", "REV-PAGINATION", 2),
    ("page of one with an offset", "db/users.sql", "SELECT id FROM users ORDER BY name LIMIT 1 OFFSET $1;", "REV-PAGINATION", 1),
    # Migrations
    ("TRUNCATE", "migrations/2.sql", "TRUNCATE TABLE users;", "REV-SQL-DESTRUCTIVE", 1),
    ("DROP without COLUMN", "migrations/2.sql", "ALTER TABLE users DROP email;", "REV-SQL-DESTRUCTIVE", 1),
    ("Alembic drop", "migrations/versions/1_x.py", 'from alembic import op\n\ndef upgrade():\n    op.drop_column("users", "email")\n\ndef downgrade():\n    pass', "REV-SQL-DESTRUCTIVE", 4),
    ("Alembic retype over several lines", "migrations/versions/1_x.py", 'def upgrade():\n    op.alter_column(\n        "users",\n        "age",\n        type_=sa.Integer(),\n    )', "REV-SQL-DESTRUCTIVE", 2),
    ("SQL in a migration script", "migrations/versions/1_x.py", 'def upgrade():\n    op.execute("ALTER TABLE users DROP COLUMN email")', "REV-SQL-DESTRUCTIVE", 2),
    ("Django", "shop/migrations/0002_x.py", 'operations = [\n    migrations.RemoveField(model_name="user", name="email"),\n]', "REV-SQL-DESTRUCTIVE", 2),
    ("TypeORM", "src/migrations/1-x.ts", 'export class X {\n  async up(queryRunner) {\n    await queryRunner.dropColumn("users", "email");\n  }\n}', "REV-SQL-DESTRUCTIVE", 3),
    ("Knex", "migrations/1_x.js", 'exports.up = (knex) => knex.schema.table("users", (t) => {\n  t.dropColumn("email");\n});', "REV-SQL-DESTRUCTIVE", 2),
    ("Rails", "db/migrate/1_x.rb", "class X < ActiveRecord::Migration[7.1]\n  def change\n    remove_column :users, :email, :string\n  end\nend", "REV-SQL-DESTRUCTIVE", 3),
    # Credentials without quotes
    ("key in .env", ".env.production", f"DEBUG=1\nJWT_SECRET={KEY}", "SEC-HIGH-ENTROPY-SECRET", 2),
    ("password in .env", ".env.production", "DB_PASSWORD=Tr0ub4dor&3xK", "SEC-HIGH-ENTROPY-SECRET", 1),
    ("password in YAML", "config/application.yml", "spring:\n  password: Tr0ub4dor&3xK", "SEC-HIGH-ENTROPY-SECRET", 2),
    ("password in a compose list", "docker-compose.yml", "environment:\n  - POSTGRES_PASSWORD=Xk9vP2mLq8RtZ4w!", "SEC-HIGH-ENTROPY-SECRET", 2),
    ("password in properties", "src/main/resources/application.properties", "spring.datasource.password=Tr0ub4dor&3xK", "SEC-HIGH-ENTROPY-SECRET", 1),
    ("key in a Dockerfile", "Dockerfile", f"FROM alpine:3.20\nENV API_KEY={KEY}\nUSER 1", "SEC-HIGH-ENTROPY-SECRET", 2),
    ("exported in a script", "scripts/run.sh", f"export API_KEY={KEY}", "SEC-HIGH-ENTROPY-SECRET", 1),
    ("AWS secret", "app/a.py", f'AWS_SECRET_ACCESS_KEY = "{AWS_SECRET}"', "SEC-HIGH-ENTROPY-SECRET", 1),
    ("AWS secret in an object", "src/s3.ts", f"const s = {{ secretAccessKey: '{AWS_SECRET}' }};", "SEC-HIGH-ENTROPY-SECRET", 1),
    ("driver in the scheme", "app/a.py", 'D = "postgresql+psycopg2://svc:Zx9Qw3Er5Ty7@db.acme.io/app"', "SEC-CONN-STRING", 1),
    ("password without a user", ".env.production", "REDIS_URL=redis://:Zx9Qw3Er5Ty7@cache.acme.io:6379/0", "SEC-CONN-STRING", 1),
    ("encoded character in a password", ".env.production", "DB_URL=mysql://svc:Zx9%40Qw3Er5@db.acme.io/app", "SEC-CONN-STRING", 1),
    ("second name on the line", "src/s3.ts", f"const s = {{ apiKey: 'My-Api-Key-Name-In-Vault-1', secretKey: '{KEY}' }};", "SEC-HIGH-ENTROPY-SECRET", 1),
    ("password below a token", "config/prod.yml", f"aws: {AWS_KEY}\npassword: Tr0ub4dor&3xK", "SEC-HIGH-ENTROPY-SECRET", 2),
    # CORS
    ("FastAPI", "app/main.py", 'app.add_middleware(\n    CORSMiddleware,\n    allow_origins=["*"],\n    allow_credentials=True,\n)', "SEC-CORS-WILDCARD-CREDS", 3),
    ("Go options", "cmd/main.go", 'c := cors.New(cors.Options{\n\tAllowedOrigins: []string{"*"},\n\tAllowCredentials: true,\n})', "SEC-CORS-WILDCARD-CREDS", 2),
    ("Go headers", "internal/mw.go", 'w.Header().Set("Access-Control-Allow-Origin", "*")\nw.Header().Set("Access-Control-Allow-Credentials", "true")', "SEC-CORS-WILDCARD-CREDS", 1),
    ("header object", "src/h.ts", 'const h = {\n  "Access-Control-Allow-Origin": "*",\n  "Access-Control-Allow-Credentials": "true",\n};', "SEC-CORS-WILDCARD-CREDS", 2),
    ("Flask", "app/__init__.py", 'CORS(app, origins="*", supports_credentials=True)', "SEC-CORS-WILDCARD-CREDS", 1),
    ("credentials fifteen lines below", "src/h.ts", 'res.set("Access-Control-Allow-Origin", "*");\n' + "next();\n" * 14 + 'res.set("Access-Control-Allow-Credentials", "true");', "SEC-CORS-WILDCARD-CREDS", 1),
    # TLS
    ("Node switch in a manifest", "k8s/d.yaml", "env:\n  - name: NODE_TLS_REJECT_UNAUTHORIZED\n    value: '0'", "SEC-TLS-VERIFY-DISABLED", 2),
    ("Go client without verification", "internal/a.go", "tr := &http.Transport{\n\tTLSClientConfig: &tls.Config{InsecureSkipVerify: true},\n}", "SEC-TLS-VERIFY-DISABLED", 2),
    ("verify=False at the end of a long call", "app/a.py", "r = requests.post(\n    url,\n    json=body,\n    headers=headers,\n    timeout=30,\n    verify=False,\n)", "SEC-TLS-VERIFY-DISABLED", 6),
    ("session without verification", "app/a.py", "self.session.verify = False", "SEC-TLS-VERIFY-DISABLED", 1),
    ("no certificate check", "app/a.py", "ctx = ssl.create_default_context()\nctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE", "SEC-TLS-VERIFY-DISABLED", 2),
    ("Node switch in compose", "docker-compose.yml", 'environment:\n  NODE_TLS_REJECT_UNAUTHORIZED: "0"', "SEC-TLS-VERIFY-DISABLED", 2),
    ("Node switch in .env", ".env.production", "NODE_TLS_REJECT_UNAUTHORIZED=0", "SEC-TLS-VERIFY-DISABLED", 1),
    ("Node switch in a Dockerfile", "Dockerfile", "FROM node:22\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\nUSER 1", "SEC-TLS-VERIFY-DISABLED", 2),
    # Hashes of credentials
    ("function name", "app/a.py", "def hash_password(raw):\n    return hashlib.md5(raw.encode()).hexdigest()", "SEC-WEAK-CRYPTO", 2),
    ("argument name", "app/a.py", "digest = hashlib.sha1(user_password.encode()).hexdigest()", "SEC-WEAK-CRYPTO", 1),
    ("Go function name", "internal/a.go", "func HashPassword(pw string) string {\n\tsum := md5.Sum([]byte(pw))\n\treturn hex.EncodeToString(sum[:])\n}", "SEC-WEAK-CRYPTO", 2),
    ("random token", "internal/a.go", 'import "math/rand"\n\nfunc GenerateSessionToken(n int) string {\n\treturn string(letters[rand.Intn(len(letters))])\n}', "SEC-WEAK-CRYPTO", 4),
    # Commands
    ("second call of a statement", "app/a.py", 'os.system("ls") or os.system(f"rm {path}")', "SEC-CMD-INJECTION", 1),
    ("script in a variable", "internal/a.go", 'cmd := exec.Command("bash", "-lc", script)', "SEC-CMD-INJECTION", 1),
    ("shell in an argument list", "app/a.py", 'subprocess.run(["bash", "-c", "tar czf " + name])', "SEC-CMD-INJECTION", 1),
    ("exec with a visible module", "src/a.ts", 'import { exec } from "node:child_process";\nexec("git clone " + url);', "SEC-CMD-INJECTION", 2),
    ("promisified exec", "src/a.ts", "const execAsync = promisify(exec);\nawait execAsync(`git clone ${url}`);", "SEC-CMD-INJECTION", 2),
    ("execSync over several lines", "src/a.ts", "execSync(\n  `docker build -t ${tag} .`,\n  { stdio: 'inherit' },\n);", "SEC-CMD-INJECTION", 1),
    ("spawn in a shell", "src/a.ts", "spawn(`ls ${dir}`, { shell: true });", "SEC-CMD-INJECTION", 1),
    ("Go over several lines", "internal/a.go", 'cmd := exec.CommandContext(ctx,\n\t"/bin/sh", "-c",\n\tfmt.Sprintf("tar czf %s", dir))', "SEC-CMD-INJECTION", 1),
    # Logs
    ("exported Go field", "internal/a.go", 'log.Printf("login %s %s", req.Email, req.Password)', "SEC-PII-IN-LOGS", 1),
    ("structured Go log", "internal/a.go", 'slog.Info("oauth", "token", resp.AccessToken)', "SEC-PII-IN-LOGS", 1),
    ("critical level", "app/a.py", "logger.critical('login %s', password)", "SEC-PII-IN-LOGS", 1),
    ("credential in a template", "src/a.ts", "console.log(`login ${user.password}`);", "SEC-PII-IN-LOGS", 1),
    ("credential in an f-string", "app/a.py", "logging.info(f'login {access_token}')", "SEC-PII-IN-LOGS", 1),
    # Metadata service
    ("metadata URL", "app/a.py", "BASE = 'http://169.254.169.254/latest/meta-data/'", "SEC-SSRF-RISK", 1),
    ("metadata host in a request", "internal/a.go", 'resp, err := http.Get("http://metadata.google.internal/computeMetadata/v1/")', "SEC-SSRF-RISK", 1),
    # Downloads
    ("sudo with a flag", "scripts/setup.sh", "curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -", "SEC-UNVERIFIED-BINARY-DL", 1),
    ("full path of the shell", "scripts/setup.sh", "curl -fsSL https://example.org/i.sh | /bin/bash", "SEC-UNVERIFIED-BINARY-DL", 1),
    ("pipe on the next line", "Dockerfile", "FROM alpine:3.20\nRUN curl -fsSL https://example.org/i.sh \\\n    | bash\nUSER 1", "SEC-UNVERIFIED-BINARY-DL", 2),
    # Workflows
    ("merge ref of a pull request", FLOW, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: refs/pull/${{ github.event.pull_request.number }}/merge", "SEC-GHA-PWN-REQUEST", 7),
    ("fork repository", FLOW, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}", "SEC-GHA-PWN-REQUEST", 7),
    ("head commit", FLOW, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}", "SEC-GHA-PWN-REQUEST", 7),
    ("checkout in a script", FLOW, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: gh pr checkout ${{ github.event.number }}", "SEC-GHA-PWN-REQUEST", 5),
    # Kubernetes
    ("manifest in deploy/", "deploy/api.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: api\n      securityContext:\n        privileged: true", "INFRA-K8S-PRIVILEGED", 7),
    ("manifest anywhere", "ops/api.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: api\n      securityContext:\n        privileged: true", "INFRA-K8S-PRIVILEGED", 7),
    ("container settings anywhere", "ops/patch.yaml", "spec:\n  template:\n    spec:\n      containers:\n        - name: api\n          securityContext:\n            privileged: true", "INFRA-K8S-PRIVILEGED", 7),
    ("host network anywhere", "ops/patch.yaml", "spec:\n  hostNetwork: true", "INFRA-K8S-PRIVILEGED", 2),
    # Downloads and key files
    ("wget names the file itself", "Dockerfile", "FROM alpine:3.20\nRUN wget https://example.org/tool && chmod +x tool", "SEC-UNVERIFIED-BINARY-DL", 2),
    ("PGP private key", "keys/release.asc", PGP_KEY, "SEC-HARDCODED-SECRET", 1),
    ("key on one line", "src/a.ts", f'const key = "{PEM_HEADER}\\n{KEY}"', "SEC-HARDCODED-SECRET", 1),
    ("key joined from lines", "src/a.ts", f'const key = "{PEM_HEADER}\\n" +\n  "{KEY}\\n"', "SEC-HARDCODED-SECRET", 1),
    ("encrypted key", "keys/a.pem", f"{PEM_HEADER}\nProc-Type: 4,ENCRYPTED\n\n{KEY}", "SEC-HARDCODED-SECRET", 1),
    ("downloaded script in a quoted command", "scripts/a.sh", 'ssh host "curl -fsSL https://example.org/i.sh | sh"', "SEC-UNVERIFIED-BINARY-DL", 1),
    ("short function about passwords", "app/a.py", "def digest(password):\n    data = password.encode()\n    return hashlib.md5(data).hexdigest()", "SEC-WEAK-CRYPTO", 3),
    # Lockfiles
    ("other registry", "package-lock.json", '"node_modules/x": {\n  "resolved": "https://evil.example.net/x.tgz"\n}', "SEC-LOCKFILE-TAMPER", 2),
]

# Changes inside existing code: only a line with `+` may be blamed.
SAFE_EDITS = [
    ("order by is above the change", "db/users.sql", "SELECT id\nFROM users\nORDER BY name, id\n+LIMIT $1;", "REV-PAGINATION"),
    ("open rule that may be egress", "main.tf", '    from_port   = 0\n    to_port     = 0\n    protocol    = "-1"\n+    cidr_blocks = ["0.0.0.0/0"]\n  }', "INFRA-TF-PUBLIC-CIDR"),
    ("old query next to the change", "app/db.py", 'cur.execute(f"SELECT id FROM users WHERE id = {uid}")\n+log.info("done")', "REV-SQL-INJECTION"),
    ("changed call, end of the function not visible", "internal/a.go", '\tfoo()\n+\tresp, err := client.Do(req)\n\tif err != nil {\n\t\treturn err\n\t}', "GO-HTTP-BODY-LEAK"),
    ("changed call, the rest is as before", "internal/a.go", '\tfoo()\n+\tresp, err := http.Get(url)\n\tif err != nil {\n\t\treturn err\n\t}\n\tdefer resp.Body.Close()\n\treturn nil\n}', "GO-HTTP-BODY-LEAK"),
    ("old call next to a change", "internal/a.go", '\tresp, err := http.Get(url)\n\tif err != nil {\n\t\treturn err\n\t}\n+\tlog.Println("done")\n\treturn nil\n}', "GO-HTTP-BODY-LEAK"),
    ("jitter in a function without credentials", "internal/a.go", '+\twait := time.Duration(rand.Intn(100))\n\ttoken := next()', "SEC-WEAK-CRYPTO"),
    ("env of an existing step", FLOW, '      - run: ./deploy.sh "$TARGET"\n        env:\n+          TARGET: ${{ github.event.issue.title }}', "INFRA-GHA-INJECTION"),
]
RISKY_EDITS = [
    ("shell module in an unchanged line", "src/a.js", "const { exec } = require('child_process');\n+exec('tar xf ' + name);", "SEC-CMD-INJECTION", 11),
    ("line of an existing script", FLOW, '      - run: |\n          echo hi\n+          echo "${{ github.event.issue.title }}"\n          echo done', "INFRA-GHA-INJECTION", 12),
    ("script whose start is not visible", FLOW, '          echo one\n          echo two\n+          echo "${{ github.event.issue.title }}"\n          echo done', "INFRA-GHA-INJECTION", 12),
    ("input in an existing script", FLOW, '      - run: |\n          echo hi\n+          echo "${{ inputs.name }}"', "SEC-GHA-INPUT-INJECTION", 12),
    ("condition of an existing query", "app/db.py", 'cur.execute(f"""\n    SELECT id FROM users\n+    WHERE name = \'{name}\'\n""")', "REV-SQL-INJECTION", 12),
    ("new call in an old function", "internal/a.go", '\tfoo()\n+\tresp, err := http.Get(url)\n+\tif err != nil {\n+\t\treturn err\n+\t}\n+\tbody, _ := io.ReadAll(resp.Body)\n\tuse(body)\n\treturn nil\n}', "GO-HTTP-BODY-LEAK", 11),
    ("new loop in an old function", "internal/a.go", '\tdefer rows.Close()\n+\tfor rows.Next() {\n+\t\tout = append(out, scan(rows))\n+\t}\n\treturn out, nil\n}', "GO-SQL-ROWS-ERR", 11),
    ("defer in an old loop", "internal/a.go", '\tfor _, p := range paths {\n\t\tf, _ := os.Open(p)\n+\t\tdefer f.Close()\n\t\tread(f)\n\t}\n}', "GO-DEFER-IN-LOOP", 12),
    ("argument of an existing call", "app/a.py", "r = requests.get(\n    url,\n+    verify=False,\n)", "SEC-TLS-VERIFY-DISABLED", 12),
]


def rows(diff: str, rule: str) -> list:
    findings, _ = run_diff(diff)
    for f in findings:
        assert f["severity"] in rk.SEVERITY_RANK and f["verification_status"] in rk.VERIFICATION_STATUSES, f
    return [(f["severity"], f["rule_id"], f["line"]) for f in findings if f["rule_id"] == rule]


class RulePrecisionTests(unittest.TestCase):
    maxDiff = None

    def test_safe_code_is_not_reported(self) -> None:
        for name, path, code, rule in SAFE:
            with self.subTest(rule, name=name):
                self.assertEqual(rows(new_file_diff(path, dedent(code).split("\n")), rule), [])

    def test_risky_code_is_reported_on_its_line(self) -> None:
        for name, path, code, rule, line in RISKY:
            with self.subTest(rule, name=name):
                self.assertEqual([ln for _, _, ln in rows(new_file_diff(path, code.split("\n")), rule)], [line])

    def test_unchanged_code_around_an_edit_is_context_not_a_finding(self) -> None:
        for name, path, code, rule in SAFE_EDITS:
            with self.subTest(rule, name=name):
                self.assertEqual([r for r in rows(edit_diff(path, code.split("\n")), rule) if r[0] in ("BLOCKER", "CRITICAL", "HIGH")], [])

    def test_an_edit_is_understood_from_the_unchanged_code_around_it(self) -> None:
        for name, path, code, rule, line in RISKY_EDITS:
            with self.subTest(rule, name=name):
                self.assertEqual([ln for _, _, ln in rows(edit_diff(path, code.split("\n")), rule)], [line])

    def test_the_function_in_the_hunk_header_is_known(self) -> None:
        call = ["+\trow := db.QueryRowContext(context.Background(), q)", "\treturn row.Scan(&x)", "}"]
        for head, expected in (("func (s *S) Get(ctx context.Context) error {", [("MEDIUM", "GO-CONTEXT-TODO", 10)]), ("func (s *S) Run() {", [])):
            self.assertEqual(rows(edit_diff("internal/a.go", call, func=head), "GO-CONTEXT-TODO"), expected)
        drop = ['    op.add_column("a", x)', '+    op.drop_column("u", "a")']
        for head, lines in (("def upgrade():", [11]), ("def downgrade():", [])):
            found = rows(edit_diff("migrations/versions/1.py", drop, func=head), "REV-SQL-DESTRUCTIVE")
            self.assertEqual([ln for _, _, ln in found], lines)

    def test_callers_of_a_removed_rpc_are_looked_up_first(self) -> None:
        proto = "\n".join([
            "diff --git a/user.proto b/user.proto", "--- a/user.proto", "+++ b/user.proto", "@@ -1,3 +1,3 @@",
            " service Users {", "-  rpc GetUser(Id) returns (User);", "+  rpc FetchUser(Id) returns (User);", " }", "",
        ])
        sliced = diff_slicer.slice_diff_texts([({"repo": "api", "number": 1, "id": "api#1", "title": "t"}, proto)], RULES)
        ctx = ProbeContext(slice_data=sliced, profile=RULES, enable_local_repo_grep=False)
        proto_grpc.run_impact_probes(ctx)
        self.assertEqual([symbol[:2] for symbol in ctx.changed_symbols], [("rpc", "GetUser"), ("rpc", "FetchUser")])

    def test_a_pin_of_an_unreleased_commit_is_named_whole(self) -> None:
        """Whoever looks the commit up needs all of it."""
        version = "v1.133.1-0.20260102030405-0123456789ab"
        meta, diff = {"repo": "api", "number": 1, "id": "api#1", "title": "t"}, new_file_diff("go.mod", [f"require example.com/acme/protobuf {version}"])
        profile = {**RULES, "stacks_config": {"proto_grpc": {"proto_module": "example.com/acme/protobuf"}}}
        ctx = ProbeContext(slice_data=diff_slicer.slice_diff_texts([(meta, diff)], RULES), profile=profile, enable_local_repo_grep=False)
        proto_grpc.run_impact_probes(ctx)
        self.assertEqual([f["title"] for f in ctx.findings], [f"Unreleased protobuf pseudo-version pin (`{version}`)"])

    def test_every_foreign_host_in_a_lockfile_is_named_the_worst_first(self) -> None:
        urls = ["https://codeload.github.com/a/a/tar.gz/1", "https://evil.example.net/b.tgz", "https://evil.example.net/c.tgz", "http://203.0.113.9/d.tgz"]
        lines = [f'"resolved": "{url}"' for url in urls]
        self.assertEqual(
            rows(new_file_diff("package-lock.json", lines), "SEC-LOCKFILE-TAMPER"),
            [("CRITICAL", "SEC-LOCKFILE-TAMPER", 2), ("CRITICAL", "SEC-LOCKFILE-TAMPER", 4), ("HIGH", "SEC-LOCKFILE-TAMPER", 1)],
        )

    def test_hosts_over_the_limit_are_counted(self) -> None:
        for count, left_out in ((5, ""), (7, " This file has more of them, in the lines 6, 7.")):
            findings, _ = run_diff(new_file_diff("package-lock.json", [f'"resolved": "https://evil{n}.example.net/b.tgz"' for n in range(count)]))
            reasons = [f["why"].partition("`http://` tarballs.")[2] for f in findings if f["rule_id"] == "SEC-LOCKFILE-TAMPER"]
            self.assertEqual(reasons, ["", "", "", "", left_out])

    def test_a_firebase_web_key_is_a_note_because_it_is_public_by_design(self) -> None:
        config = ["const cfg = {", f"  apiKey: '{GOOGLE_KEY}',", "  authDomain: 'x.firebaseapp.com',", "};"]
        self.assertEqual(rows(new_file_diff("src/firebase.ts", config), "SEC-HARDCODED-SECRET"), [("LOW", "SEC-HARDCODED-SECRET", 2)])
        del config[2]
        self.assertEqual(rows(new_file_diff("src/maps.ts", config), "SEC-HARDCODED-SECRET"), [("BLOCKER", "SEC-HARDCODED-SECRET", 2)])

    def test_no_text_repeats_a_credential_that_the_rules_recognise(self) -> None:
        for path, code in (
            (".env.production", f"NODE_TLS_REJECT_UNAUTHORIZED=0\nJWT_SECRET={KEY}\nDB_PASSWORD=Tr0ub4dor&3xK"),
            ("app/a.py", f"requests.get(url, verify=False)\nJWT_SECRET = '{KEY}'\nDB_PASSWORD = 'Tr0ub4dor&3xK'"),
        ):
            findings, _ = run_diff(new_file_diff(path, code.split("\n")))
            self.assertIn("SEC-TLS-VERIFY-DISABLED", {f["rule_id"] for f in findings})
            for f in findings:
                with self.subTest(path, rule=f["rule_id"]):
                    self.assertNotIn(KEY, str(f))
                    self.assertNotIn("Tr0ub4dor&3xK", str(f))

    def test_masking_leaves_ordinary_code_readable(self) -> None:
        for line in (
            "token = Config2.fromFile",
            "  password: Str0ngPasswordType;",
            "password = getPassword1(user.Name)",
            "+  accessToken: AuthToken2.Value,",
        ):
            self.assertEqual(redact(line), line)


if __name__ == "__main__":
    unittest.main()
