<div align="center">

# Review Kit (`rk`)

**Hệ sinh thái Review Code, Onboarding Peer-PR & Kiểm chứng Business Accuracy — Di động, Đa dự án, Tối ưu Token**

[![Version](https://img.shields.io/badge/version-3.6.0-0ea5e9?style=flat-square)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.9%2B-3b82f6?style=flat-square)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-10b981?style=flat-square)](pyproject.toml)
[![Golden Evals](https://img.shields.io/badge/golden%20evals-100%25%20F1-10b981?style=flat-square)](#kiểm-thử--golden-evals)
[![License: MIT](https://img.shields.io/badge/license-MIT-6366f1?style=flat-square)](LICENSE)

[English](README.md) · **Tiếng Việt**

[Bắt đầu nhanh](#bắt-đầu-nhanh) · [Kiến trúc tổng quan](#kiến-trúc-tổng-quan) · [Pipeline 4 giai đoạn](#pipeline-review-4-giai-đoạn) · [Tối ưu Token](#hiệu-năng--tối-ưu-token) · [Tài liệu CLI](docs/cli-reference.md) · [Cấu hình Profile](docs/profiles.md)

</div>

---

Các PR lớn thường làm nghẽn quy trình review code: reviewer bị ngợp trước hàng nghìn dòng diff, phải mở hàng loạt tab GitHub Issues, Jira, Confluence, Figma chỉ để hiểu ticket làm gì, trong khi các AI reviewer thông thường dễ tràn context window và spam nhận xét sai (false positives).

**Review Kit v3** giải quyết tận gốc bài toán này bằng **Core Engine deterministic-first không phụ thuộc thư viện ngoài**, kết hợp **9 Stack Packs tự kích hoạt** (bao gồm `security` và `infra` cho Docker/K8s/Terraform/GitHub Actions), **điều tra Spec & Figma 4-hop**, **các ống kính chuyên môn chạy clean-context**, **Adversarial Judge + Tường lửa 5 cổng kiểm chứng**, **Monthly Audit Log (`rk audit`)** và **Review Cockpit HTML tương tác** — dùng lại ngay cho **mọi repo GitHub mà không cần fork hay copy-paste**.

---

## Kiến trúc tổng quan

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/architecture-overview-dark.png">
    <img src="docs/diagrams/architecture-overview-light.png" alt="Mọi dự án dùng chung một bản Review Kit: skill cho AI, engine và 9 bộ luật. Review Kit đọc pull request và spec, trả về trang review, draft review và báo cáo CI. Mỗi dự án chỉ thêm luật riêng của mình." width="700">
  </picture>
</p>

> *File nguồn Excalidraw chỉnh sửa trực tiếp: [architecture-overview.excalidraw](docs/diagrams/architecture-overview.excalidraw) · [SVG](docs/diagrams/architecture-overview.svg) · [Tài liệu kiến trúc chi tiết](docs/architecture.md)*

### Điểm nổi bật

| Tính năng | Giá trị mang lại |
|---|---|
| **Một Core, Mọi Dự án** | Tách biệt hoàn toàn Core Engine (`core/`), bộ luật theo ngôn ngữ (`packs/`) và cấu hình riêng từng dự án (`profile.json`). |
| **Zero-Config ngay lập tức** | Dán bất kỳ GitHub PR URL nào là chạy được ngay — tự nhận diện ngôn ngữ, phân tầng rủi ro `L0`–`L8`, GitHub Issues, `REVIEW.md`/`AGENTS.md` và probes tương ứng. |
| **Onboarding Peer-PR 4-Hop** | Tự động truy vết GitHub Issues, Jira ticket/epic, trang Confluence và thiết kế Figma (MCP / REST / cache cục bộ) để xuất **Ticket Onboarding Brief** + **Guided Reading Tour**. |
| **Không tài liệu nào mất mà không ai hay** | AI đọc nguyên văn ticket, trang, thiết kế và file, không chỉ đọc bản trích. Chỗ nào không đọc được hoặc không đủ chỗ đều được nêu tên kèm lý do, cho cả AI lẫn trang review. |
| **Chấm điểm độc lập 2 trục (Dual Scorecards)** | Chấm riêng **Code Quality (`A`–`F`)** và **Business Accuracy (`A`–`F`, `NO_SPEC`, hoặc `PENDING_AUDIT`)** kèm bảng RTM 2 chiều và Truth Table. |
| **Giảm tới 91%–96.5% Token LLM** *(đo một lần)* | Lệnh 1 bước `rk prepare` chạy song song `investigate`+`probe`+`quality`, cắt file generated (`L8`), lập chỉ mục test (`L7`), và chế độ **Delta Round 2+** (`--auto-since`) cắt tiếp **60–85%** token ở các vòng review sau. |
| **Golden Patterns & 4 Chế độ Rule** | Tự quét linter config & file mẫu chuẩn (`exemplars[]`) thành `coding_conventions[]` (~150 tok lọc theo ngôn ngữ/layer) + 4 chế độ rule JSON có bảo vệ ReDoS (`forbid`, `require_in_file`, `import_boundary`, `naming`). |
| **Tường lửa kiểm chứng & Telemetry** | `rk-judge` clean-context + 5 cổng lọc deterministic + vòng phản hồi Tricorder `metrics.json` (`rk profile metrics`) loại bỏ hallucination, dòng ngoài diff và cảnh báo rule nhiễu. |
| **Bảo mật 4 lớp** | Rule có sẵn cho OWASP/CWE, secret, supply chain và lockfile + tra CVE của dependency thay đổi trên OSV.dev + kết quả từ scanner ngoài hoặc file SARIF (`rk security`) + lens `rk-sec` cho IDOR/phân quyền, và `rk-judge` kiểm tra khả năng khai thác. |
| **Cockpit, Markdown & SARIF CI** | Cockpit HTML gói trong một khung: danh sách finding, code ở đúng dòng của finding đang mở, và nút quyết định ngay bên cạnh (`j`/`k` để chuyển, `/` để tìm, sáng và tối `t`), cùng `rk export --format markdown\|sarif` và `--fail-on` cho CI. |
| **Audit Định Kỳ Hàng Tháng (`rk audit`)** | Tự ghi nhật ký cục bộ an toàn theo tháng (`audit/events-YYYY-MM.jsonl`), sinh Dashboard HTML Light/Dark đo độ chính xác/nhiễu của từng rule, ghi nhận bug bị sót (`rk audit note`) và đề xuất kế hoạch cải thiện cho tháng sau. |
| **Đa nền tảng (Multi-Harness)** | Chạy qua CLI độc lập (`rk`), Claude Code (`~/.claude/skills/rk-*`, cùng agent gọn cho các lens `~/.claude/agents/rk-lens.md`), Antigravity Plugin (`~/.gemini/config/plugins/review-kit/`), và Codex / `.agents/skills/`. |

---

## Bắt đầu nhanh

### 1. Cài đặt (Đa nền tảng)

Chỉ cần **Python 3.9+ chuẩn** (không cài thêm bất kỳ package bên thứ 3 nào).

```sh
git clone https://github.com/nv-minh/review-kit.git ~/Documents/review-kit
cd ~/Documents/review-kit

# Xem trước các symlink cho CLI (~/.local/bin/rk), Claude Code và Antigravity Plugin
python3 install.py link --target all

# Áp dụng cài đặt
python3 install.py link --target all --apply

# Kiểm tra môi trường, transport (gh-axi/gh, twg, Figma, Lavish) và danh sách profile
rk doctor
rk profile list
```

### 2. Review ngay bất kỳ GitHub PR nào (Zero-Config)

```sh
RUN="${REVIEW_KIT_STATE_DIR:-$HOME/.local/state/review-kit}/runs/pr-42"

# Stage 0 — Chạy gom 1 lệnh song song (0 LLM tokens; thêm --auto-since cho Delta Round 2+)
rk prepare --prs https://github.com/org/repo/pull/42 --out-dir "$RUN" --auto-since

# Hoặc tự review nhánh local trước khi mở PR (chỉ đọc qua `git -C`):
# rk prepare --git-range main..HEAD --repo-path /path/to/repo --out-dir "$RUN" --ci --ci-format sarif --fail-on high

# Stage 3–4 — Kiểm chứng qua 5 cổng, mở Cockpit hoặc xuất Markdown / SARIF 2.1.0
# (thêm --spec "$RUN/spec-contract.json" cho `rk verify` khi `rk prepare` đã tạo file đó)
rk verify --slice "$RUN/slice.json" --probe "$RUN/probe.json" --quality "$RUN/quality.json" --security "$RUN/security.json" --brief-md "$RUN/ticket-brief.md" --out "$RUN/review.json"
rk render "$RUN/review.json" --open
rk export "$RUN/review.json" --format sarif --out "$RUN/review.sarif.json" --fail-on high
```

Khi dùng trong **Claude Code**, **Antigravity**, hoặc **Codex**, chỉ cần gọi skill `rk-orchestrator` kèm đường dẫn PR (hoặc `rk-triage` để quét & xếp hạng thứ tự review tất cả PR đang mở).

### 3. Onboard dự án mới trong 2 phút (`rk init` hoặc AI `/rk-onboard`)

```sh
# Quét nhanh deterministic (tự nhận repo, cạnh phụ thuộc manifest & thứ tự stack_order)
rk init /path/to/my-repo                                      # lưu in-repo (<repo>/.review-kit/profile.json)
rk init /path/to/my-workspace --personal --brand "Acme"       # lưu cá nhân (~/.config/review-kit/profiles/<id>/)

# Hoặc để AI tự quét liên kết đa repo (BE/FE/proto/infra) & tài liệu qua skill `/rk-onboard`:
#   Gọi `/rk-onboard /path/to/my-workspace` trong Claude Code, Antigravity, hoặc Codex
#   (luồng 3 bước: `rk init --scan-pack` -> AI draft -> `rk profile verify-draft` dry-run -> `rk profile apply-draft --apply`)

# Kiểm tra tính hợp lệ của profile
rk profile validate --profile acme
```

---

## Pipeline Review 4 giai đoạn

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/review-pipeline-dark.png">
    <img src="docs/diagrams/review-pipeline-light.png" alt="Ai làm gì trong Stage 0 đến 4: rk chuẩn bị hai file ngắn mà không dùng AI, tối đa 6 AI reviewer và một judge làm việc với hai file đó, rk kiểm tra finding qua 5 cổng, còn bạn quyết định gửi gì vào draft review." width="700">
  </picture>
</p>

> *File nguồn Excalidraw: [review-pipeline.excalidraw](docs/diagrams/review-pipeline.excalidraw) · [SVG](docs/diagrams/review-pipeline.svg)*

1. **Stage 0 — Deterministic Preparation (`0` LLM token):** `rk slice` phân tầng `L0`–`L8` & lọc bỏ `L8` generated; `rk investigate` + `rk spec` truy vết 4-hop GitHub Issues / Jira / Confluence / Figma, bắt đầu từ mọi thứ mọi người đã viết về PR (cả comment và commit), rồi gom nguyên văn tài liệu và các yêu cầu (quá nhiều thì ticket của PR được giữ, các chỗ còn lại dành cho phần gần với thay đổi nhất, và mỗi tài liệu ghi rõ đã giữ bao nhiêu), kèm danh sách tài liệu không ai đọc được, file dữ liệu và bảng mà thiết kế nhắc nhưng diff không có; `rk probe` + `rk quality` chạy Stack Packs & luật JSON; `rk pack` gom những gì lens nào cũng cần vào `llm-pack.json`, với định tuyến tự động (`quick` / `standard` / `deep`), và nội dung tài liệu vào `spec-pack.json`.
2. **Stage 1–2 — Adaptive Clean-Context Lenses:** Các lens chuyên biệt (`rk-brief`, `rk-biz`, `rk-audit`, `rk-quality`, `rk-sec`, `rk-impact`) đọc `llm-pack.json` và tài liệu SSOT đúng ngôn ngữ; chỉ `rk-biz` và `rk-brief` đọc thêm `spec-pack.json`. Cần thêm một chi tiết trong tài liệu thì hỏi `rk find` theo tên, nó trả về những dòng gần nhất. AI đọc gì thì mỗi bước sau đều trả tiền lại cho phần đó, nên trên Claude Code mỗi lens chạy trong agent `rk-lens`, chỉ mang theo những công cụ mà lens cần. Riêng `rk-sec` chỉ kích hoạt khi PR chạm bề mặt bảo mật (auth/API/DB/crypto/dep/LLM) và `rk-biz` chạy hoàn toàn cô lập để đảm bảo tính khách quan khi đối chiếu spec. Hai câu phải có trả lời: PR có đọc, ghi đúng nguồn dữ liệu mà spec nêu không (`rk-biz`, khi có spec), và input lớn nhất có xong trước giới hạn thời gian không (`rk-audit`). Số liệu nào không tài liệu nào ghi thì trang review soạn sẵn câu hỏi cho author.
3. **Stage 3 — Adversarial Judge & 5-Gate Firewall:** `rk-judge` phản biện độc lập các finding mức `HIGH+` (`KEEP` / `DROP` / `DOWNGRADE`), theo danh sách ngắn mà `rk candidates` soạn; nó cũng chỉ ra hai finding nào là cùng một lỗi, để gộp thành một thẻ và chỉ tính một lần; finding của `custom_rules` và `custom_probes` bị nó bác thì vẫn hiện kèm lý do, nhưng không tính vào điểm và kết luận; `rk verify` ép qua 5 cổng xác thực (Diff Line Grounding, lọc L8/linter, bộ nhớ dismiss có bảo vệ `BLOCKER`/`SECURITY`/`BIZ`, gộp trùng lặp theo root-cause, và chấm điểm Dual Scorecards). `rk verify` cũng tra nguồn của từng bước, từng quy tắc của `rk-brief`: nguồn không có thật thì cảnh báo, không có nguồn thì ghi là suy đoán. `rk-impact` còn dẫn cả code ngoài diff: những chỗ đó `rk verify` không tra được, và trang có ghi rõ.
4. **Stage 4 — Interactive Cockpit & Safe Draft Actions:** `rk render` xuất Review Cockpit thành một file HTML, không tải gì từ mạng. Trang mở ở Tổng quan (PR làm gì, bạn cần tự kiểm tra gì, hỏi author gì), rồi hiện từng finding: dòng code, lý do và nút quyết định; quyết xong thì tự sang finding kế tiếp. Luồng nghiệp vụ, quy tắc, thay đổi kỹ thuật và ảnh hưởng đều ghi rõ lấy từ đâu: bấm vào là mở đúng dòng code (kể cả dòng đã bị xoá) hoặc đúng yêu cầu, và chỉ dòng cần kiểm tra mới mang dấu. Tải lại file không mất quyết định; trong Lavish trang không lưu được gì, và panel có báo. *Gửi review* liệt kê những gì sẽ gửi, rồi chuyển cho agent (Lavish) hoặc tải về thành file JSON. `rk action` biến quyết định của reviewer thành tài liệu handoff, chỉ số sức khỏe bộ luật (`metrics.json`), và **chỉ tạo GitHub Pending Draft Review** (không bao giờ tự publish).

---

## Hiệu năng & Tối ưu Token

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/token-economy-dark.png">
    <img src="docs/diagrams/token-economy-light.png" alt="Diff và spec thô của hai pull request, khoảng 1.32M và 416k token, dài hơn một context window 200k token. llm-pack.json chỉ cần 45.6k và 36.1k token, vì nó bỏ code tự sinh và rút gọn test. Nội dung spec nằm ở một file riêng, cho hai trong số các reviewer." width="700">
  </picture>
</p>

> *File nguồn Excalidraw: [token-economy.excalidraw](docs/diagrams/token-economy.excalidraw) · [SVG](docs/diagrams/token-economy.svg)*

`llm-pack.json` chứa tối đa 140 dòng diff cho mỗi file production và 1,800 dòng cho cả review, bắt đầu từ những file có finding nặng.
Với test, nó chỉ giữ tên, tối đa 20 tên mỗi file; với tài liệu, tối đa 12 câu có giới hạn, ví dụ dung lượng hay thời gian.
Đổi hai giới hạn đầu bằng `rk pack --max-prod-lines` và `--max-total-lines`.

`spec-pack.json` chứa các yêu cầu, tối đa 25 luật nghiệp vụ, 25 map field, 20 trạng thái UI và 12 tên dữ liệu mà diff không có.
Với văn bản của tài liệu, nó giữ nguyên văn tới 24,000 ký tự, phần gần với thay đổi nhất được giữ trước (`max_document_chars` trong profile).
Bản đầy đủ của từng tài liệu nằm trong `spec-texts/` bên cạnh, và `rk find` tìm trong tất cả.

> Các số liệu benchmark bên dưới được đo một lần trên 2 PR nội bộ và không thể tái lập từ repo này.
> Khi đó `llm-pack.json` còn chứa cả các yêu cầu, và chưa có `spec-pack.json`. Hãy xem chúng là ví dụ minh họa, không phải cam kết.

| Benchmark *(2 PR nội bộ, đo một lần)* | Trước tối ưu (`raw slice + specs`) | Sau tối ưu (`llm-pack.json`) | Mức cải thiện |
|---|---:|---:|---:|
| **FE Peer PR** *(37 files + Figma)* | 1,582 KB (`~416k` tok) | 137 KB (`36.1k` tok) | **-91.3% token** |
| **BE Service PR** *(170 files)* | 5,011 KB (`~1.32M` tok) | 173 KB (`45.6k` tok) | **-96.5% token** |
| **Nhiễu yêu cầu Spec** | 155 mục nhiễu | 0 mục nhiễu | **-100% nhiễu** |
| **Tốc độ Probe đa repo** | Quét tuần tự từng symbol | Batched `git -C` grep | **-89% thời gian** |
| **Số node DOM của Cockpit** *(`tests/board-full.json`, tái lập được)* | 1,951 node, cao 6,680 px *(3.5.0)* | 530 node, vừa một màn hình | **-73% DOM** |
| **Golden Regression Evals** | Core (16 cases) + Example (5 cases) | `TP=72, FP=0, FN=0` | **100% Precision · 100% Recall** |

---

## Stack Packs & nguồn lấy ticket

### Stack Packs (`packs/stacks/`)

Tự kích hoạt theo loại file mà PR chạm tới (hoặc ghim qua `profile.stacks`; tắt từng rule bằng `disabled_rules[]`):

| Pack | Loại file | Kiểm tra những gì |
|---|---|---|
| `universal` | Mọi ngôn ngữ | Nhánh gốc đã cũ, file không đọc được (`REV-UNREAD-FILE`), comment kiểu AI viết thừa, TODO không có ticket, file generated bị sửa tay |
| `security` | Mọi ngôn ngữ, file cấu hình, lockfile, `.github/workflows` | Secret và chuỗi kết nối, command injection, SSRF, path traversal, XXE, mã hoá yếu, tắt kiểm tra TLS, CORS mở, mật khẩu trong log, prompt injection, ký tự Unicode ẩn, workflow và lệnh tải về không an toàn, lockfile trỏ sang host lạ |
| `sql` | `.sql`, migration, `L4` | Lệnh xoá dữ liệu trong SQL và thư viện migration (Alembic, Django, TypeORM, Knex, Sequelize, Rails), SQL injection kể cả khi viết nhiều dòng, `UPDATE`/`DELETE` không có `WHERE`, `LIKE`/`ILIKE` không escape, phân trang không ổn định |
| `go` | `.go` | `defer` trong vòng lặp, không đóng HTTP body, thiếu `rows.Err()`, `context.Background()` trong hàm đã có ctx, `err ==` thay vì `errors.Is`, hàm quá dài hoặc lồng sâu, thiếu doc comment, bọc lỗi |
| `ts_react` | `.ts`, `.tsx`, `.js`, `.jsx` | `dangerouslySetInnerHTML`/`eval`, `target="_blank"` thiếu `noopener`/`noreferrer`, `catch` rỗng, `useEffect` thiếu cleanup, `as any`, console còn sót, màu viết cứng |
| `python` | `.py` | `eval`/`exec`/`pickle`/`yaml.load`/`shell=True`, `requests` không có `timeout=`, `except` nuốt lỗi, tham số mặc định mutable, debugger, test bị skip |
| `infra` | `Dockerfile`, `.tf`, Helm, YAML Kubernetes ở mọi thư mục, `.github/workflows` | `USER root`, image `:latest`, K8s `privileged: true`/`runAsUser: 0`, Terraform mở `0.0.0.0/0` cho cổng quản trị hoặc DB, chèn lệnh qua `${{ github.event.* }}` |
| `proto_grpc` | `.proto`, `go.mod` | Ghim protobuf vào bản chưa release, các service ghim lệch nhau, truy vết nơi gọi RPC |
| `graphql` | `.graphql`, `.gql`, hook FE | Mutation thiếu xử lý lỗi, thiếu kiểm tra `userErrors`, cache không được làm mới |

### Nguồn ticket & spec (`packs/trackers/` và `core/`)

| Nguồn | Cách đọc | Dùng để |
|---|---|---|
| **GitHub Issues** | `gh-axi` → `gh` CLI | Mặc định, không cần cấu hình: issue và PR được nhắc tới (`#123`, `Fixes #123`, URL, thanh bên của PR) |
| **Atlassian (Jira / Confluence)** | `twg` CLI / Rovo / MCP | Ticket, Epic cha, sub-task, ticket liên quan và trang Confluence, kèm comment. Whiteboard và database chỉ được nêu tên |
| **Figma** | `figma_figma` MCP → REST API → cache cục bộ | Thông tin màn hình, ảnh chụp và `get_design_context` (tối đa 2 node chính) |
| **Tài liệu cục bộ** | Đọc file trực tiếp | `.md`, `.html`, `.xlsx`, `.csv`, `.docx`, SVG, mail đã lưu, `REVIEW.md`, `AGENTS.md`, `CLAUDE.md`, thư mục RFC. PDF và ảnh chỉ được nêu tên |

Tài liệu nào không đọc được sẽ được nêu tên kèm lý do, trong cảnh báo và trên board.

---

## Cơ chế tự nhận diện Profile (5 tầng)

Mỗi lệnh `rk` tự chọn đúng profile theo thứ tự ưu tiên từ cao xuống thấp:

1. `--profile <name|path>` *(cờ CLI chỉ định trực tiếp; thư mục cục bộ phải viết dạng `./folder`)*
2. `$REVIEW_KIT_PROFILE` *(biến môi trường)*
3. File `<git-root>/.review-kit/profile.json` gần nhất *(profile dùng chung trong repo; khi chưa được tin cậy thì profile của chính bạn cho repo đó được ưu tiên)*
4. Tự động khớp `owner/repo` của PR với `~/.config/review-kit/profiles/` và `profiles/` tích hợp sẵn
5. Profile mặc định Zero-Config (`profiles/default/profile.json`)

Bạn có thể khai báo luật riêng bằng **JSON thuần** (`custom_rules[]`) không cần viết Python, hoặc mở rộng bằng `probes.py`. Xem chi tiết tại [docs/profiles.md](docs/profiles.md).

---

## Agent Skills (`skills/rk-*`)

| Skill | Vai trò |
|---|---|
| `rk-onboard` | Onboard workspace với AI: gói quét không tốn token, tìm liên kết giữa các repo (`topology.edges[]`), chạy thử rule qua 4 cổng, cập nhật an toàn bằng `--refresh` |
| `rk-orchestrator` | Điều phối toàn bộ một lần review (Stage 0 → các lens → Judge → Cockpit) |
| `rk-triage` | Quét PR đang mở ở nhiều repo, dựng thứ tự phụ thuộc, phát hiện conflict, xếp thứ tự review |
| `rk-spec` | Truy vết GitHub Issues / Jira / Confluence / Figma và tạo `review-kit.spec.v1` |
| `rk-brief` | Tóm tắt ticket cho người chưa biết gì về PR (nghiệp vụ, kỹ thuật, ý định so với diff, Figma, thứ tự đọc), mỗi bước và quy tắc đều có nguồn |
| `rk-map` | Chỉ tạo thứ tự đọc code và danh sách việc con người phải tự kiểm tra |
| `rk-biz` | Đối chiếu nghiệp vụ với spec trong context cô lập (RTM hai chiều, Truth Table, ánh xạ field) |
| `rk-audit` | Tìm lỗi logic, đồng thời, toàn vẹn dữ liệu và trường hợp biên |
| `rk-sec` | Review bảo mật, chỉ chạy khi PR chạm bề mặt bảo mật: ranh giới tin cậy, phân quyền, IDOR/BOLA, mass assignment, TOCTOU, bảo mật AI/LLM |
| `rk-quality` | Chất lượng code theo từng ngôn ngữ: cấu trúc, cách xử lý lỗi, chất lượng test |
| `rk-impact` | Ảnh hưởng sang repo khác, thay đổi contract/schema, nơi gọi tới, biến thể dữ liệu, thứ tự deploy và cách hoàn tác |
| `rk-judge` | Phản biện từng finding trong context mới (`KEEP` / `DROP` / `DOWNGRADE`) và kiểm tra khả năng khai thác |
| `rk-cockpit` | Mở Cockpit, tóm tắt kết quả và xử lý quyết định qua `rk action` |

---

## Cam kết An toàn & Bảo mật

- **Chỉ đọc tuyệt đối trên repo mục tiêu:** Mọi lệnh git đều dùng `git -C <abs-path>`, không bao giờ sửa file, commit, hay checkout trên repo đang review.
- **Chỉ tạo GitHub Pending Draft Review:** `rk action --apply-draft-review` không bao giờ truyền trường `event` (`APPROVE`/`REQUEST_CHANGES`/`COMMENT`). Mọi review đều ở trạng thái nháp để con người kiểm tra cuối trước khi gửi, kèm cơ chế bảo vệ HTTP 422 tự chuyển comment ngoài diff lên review body.
- **Chống XSS & kiểm tra Magic-Byte:** Kiểm tra schema trước khi render, chặn URL `javascript:`/`data:`, xác thực magic byte (`PNG`/`JPEG`/`WEBP`) và thư mục hợp lệ trước khi nhúng ảnh thiết kế Figma.
- **Không phụ thuộc package ngoài:** 100% thư viện chuẩn Python 3.9+.

---

## Audit Định Kỳ & Cải Tiến Liên Tục (`rk audit`)

Mọi phiên chạy `rk prepare`, `rk verify`, `rk action` và `rk profile apply-draft` tự động ghi metadata cục bộ (đã lọc bỏ secret, không lưu mã nguồn diff) vào `$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl` (tắt bằng `REVIEW_KIT_AUDIT_LOG=0` hoặc `--no-audit-log`):

```sh
# 1. Xem trạng thái nhật ký các tháng đã ghi
rk audit status

# 2. Ghi nhận bug bị sót (False Negative) hoặc ý tưởng thêm rule mới
rk audit note --kind missed-bug --repo payments-api --text "Sót kiểm tra nil trong gRPC interceptor"

# 3. Xuất báo cáo tổng kết cuối tháng (Terminal, Markdown, JSON hoặc HTML Dashboard Light/Dark)
rk audit summary --month 2026-12 --format html --open
rk audit export --month 2026-12 --format markdown --redact-titles --out audit-2026-12.md
```

---

## Kiểm thử & Golden Evals

Chạy toàn bộ cổng kiểm thử (compile check, validate profile, toàn bộ unit/integration tests, 16 Core Zero-Config evals và 5 Example multi-repo evals; `--strict` fail ngay khi có bất kỳ case nào lỗi):

```sh
make check
```

Hoặc chạy riêng từng phần:

```sh
make test          # unit & integration test
make eval-core     # 16 golden eval không cần cấu hình (--strict: sai một case là fail)
make eval-example  # 5 golden eval với profile nhiều repo
make static        # ruff và mypy (pip install -r requirements-dev.txt)
make coverage      # test kèm branch coverage và ngưỡng tối thiểu
make doctor        # kiểm tra transport, scanner, nhật ký audit và profile
```

---

## Cấu trúc repo

```text
review-kit/
├── bin/rk                     # Điểm vào của CLI
├── core/                      # Engine review, chỉ dùng thư viện chuẩn
├── packs/
│   ├── stacks/                # 9 Stack Packs (universal, security, sql, go, ts_react, python, infra, proto_grpc, graphql)
│   └── trackers/              # Adapter đọc ticket (github_issues)
├── profiles/
│   ├── default/               # Profile mặc định khi chưa cấu hình
│   ├── _template/             # Mẫu profile.json + probes.py.example
│   └── example-microservices/ # Profile mẫu cho 4 repo, kèm probes.py
├── skills/rk-*/               # 13 agent skill
├── assets/                    # Mẫu HTML của Cockpit, Triage Radar và Audit Dashboard
├── schemas/contracts.md       # Các JSON contract review-kit.*.v1
├── evals/                     # Golden eval (core-cases + example-cases)
├── tests/                     # Unit & integration test
├── docs/                      # Kiến trúc, profile, CLI và sơ đồ Excalidraw
├── install.py                 # Lớp bọc tương thích cũ của core/installer.py
├── SECURITY.md                # Cam kết bảo mật và cách báo lỗ hổng
├── pyproject.toml             # Đóng gói theo PEP 621, không có dependency
└── Makefile                   # Các lệnh check, test, eval, doctor và install
```

---

## Tài liệu

- [Kiến trúc hệ thống (Architecture Deep Dive)](docs/architecture.md)
- [Hướng dẫn Profile & Custom Rules](docs/profiles.md)
- [Bảng tra cứu lệnh CLI (`rk`)](docs/cli-reference.md)
- [Chuẩn dữ liệu (`review-kit.*.v1`)](schemas/contracts.md)
- [Chính sách Bảo mật (Security Policy)](SECURITY.md)
- [Hướng dẫn đóng góp (Contributing)](CONTRIBUTING.md)
- [Lịch sử phiên bản (Changelog)](CHANGELOG.md)

## Giấy phép

[MIT](LICENSE)
