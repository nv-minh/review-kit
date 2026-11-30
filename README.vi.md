<div align="center">

# Review Kit (`rk`)

**Hệ sinh thái Review Code, Onboarding Peer-PR & Kiểm chứng Business Accuracy — Di động, Đa dự án, Tối ưu Token**

[![Version](https://img.shields.io/badge/version-3.4.0-0ea5e9?style=flat-square)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.9%2B-3b82f6?style=flat-square)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-10b981?style=flat-square)](pyproject.toml)
[![Golden Evals](https://img.shields.io/badge/golden%20evals-100%25%20F1-10b981?style=flat-square)](#kiểm-thử--golden-evals)
[![License: MIT](https://img.shields.io/badge/license-MIT-6366f1?style=flat-square)](LICENSE)

[English](README.md) · **Tiếng Việt**

[Bắt đầu nhanh](#bắt-đầu-nhanh) · [Kiến trúc tổng quan](#kiến-trúc-tổng-quan) · [Pipeline 4 giai đoạn](#pipeline-review-4-giai-đoạn) · [Tối ưu Token](#hiệu-năng--tối-ưu-token) · [Tài liệu CLI](docs/cli-reference.md) · [Cấu hình Profile](docs/profiles.md)

</div>

---

Các PR lớn thường làm nghẽn quy trình review code: reviewer bị ngợp trước hàng nghìn dòng diff, phải mở hàng loạt tab GitHub Issues, Jira, Confluence, Figma chỉ để hiểu ticket làm gì, trong khi các AI reviewer thông thường dễ tràn context window và spam nhận xét sai (false positives).

**Review Kit v3** giải quyết tận gốc bài toán này bằng **Core Engine deterministic-first không phụ thuộc thư viện ngoài**, kết hợp **8 Stack Packs tự kích hoạt** (bao gồm `infra` cho Docker/K8s/Terraform/GitHub Actions), **điều tra Spec & Figma 4-hop**, **các ống kính chuyên môn chạy clean-context**, **Adversarial Judge + Tường lửa 5 cổng kiểm chứng**, **Monthly Audit Log (`rk audit`)** và **Review Cockpit HTML tương tác** — dùng lại ngay cho **mọi repo GitHub mà không cần fork hay copy-paste**.

---

## Kiến trúc tổng quan

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/architecture-overview-dark.png">
    <img src="docs/diagrams/architecture-overview-light.png" alt="Kiến trúc Review Kit v3 — Engine + Stack Packs + Project Profiles" width="920">
  </picture>
</p>

> *File nguồn Excalidraw chỉnh sửa trực tiếp: [architecture-overview.excalidraw](docs/diagrams/architecture-overview.excalidraw) · [SVG](docs/diagrams/architecture-overview.svg) · [Tài liệu kiến trúc chi tiết](docs/architecture.md)*

### Điểm nổi bật

| Tính năng | Giá trị mang lại |
|---|---|
| **Một Core, Mọi Dự án** | Tách biệt hoàn toàn Core Engine (`core/`), bộ luật theo ngôn ngữ (`packs/`) và cấu hình riêng từng dự án (`profile.json`). |
| **Zero-Config ngay lập tức** | Dán bất kỳ GitHub PR URL nào là chạy được ngay — tự nhận diện ngôn ngữ, phân tầng rủi ro `L0`–`L8`, GitHub Issues, `REVIEW.md`/`AGENTS.md` và probes tương ứng. |
| **Onboarding Peer-PR 4-Hop** | Tự động truy vết GitHub Issues, Jira ticket/epic, Confluence PRD/whiteboard và thiết kế Figma (MCP / REST / cache cục bộ) để xuất **Ticket Onboarding Brief** + **Guided Reading Tour**. |
| **Chấm điểm độc lập 2 trục (Dual Scorecards)** | Chấm riêng **Code Quality (`A`–`F`)** và **Business Accuracy (`A`–`F`, `NO_SPEC`, hoặc `PENDING_AUDIT`)** kèm bảng RTM 2 chiều và Truth Table. |
| **Giảm 91%–96.5% Token LLM** | Lệnh 1 bước `rk prepare` chạy song song `investigate`+`probe`+`quality`, cắt file generated (`L8`), lập chỉ mục test (`L7`), và chế độ **Delta Round 2+** (`--auto-since`) cắt tiếp **60–85%** token ở các vòng review sau. |
| **Golden Patterns & 4 Chế độ Rule** | Tự quét linter config & file mẫu chuẩn (`exemplars[]`) thành `coding_conventions[]` (~150 tok lọc theo ngôn ngữ/layer) + 4 chế độ rule JSON có bảo vệ ReDoS (`forbid`, `require_in_file`, `import_boundary`, `naming`). |
| **Tường lửa kiểm chứng & Telemetry** | `rk-judge` clean-context + 5 cổng lọc deterministic + vòng phản hồi Tricorder `metrics.json` (`rk profile metrics`) loại bỏ hallucination, dòng ngoài diff và cảnh báo rule nhiễu. |
| **Cockpit, Markdown & SARIF CI** | Cockpit HTML hỗ trợ **Dark/Light (`t`)**, đồ thị Topology SVG, tìm kiếm `/`, phím tắt `j/k`, Delta drawer, Copy Markdown, cùng `rk export --format markdown\|sarif` và `--fail-on` cho CI. |
| **Audit Định Kỳ Hàng Tháng (`rk audit`)** | Tự ghi nhật ký cục bộ an toàn theo tháng (`audit/events-YYYY-MM.jsonl`), sinh Dashboard HTML Light/Dark đo độ chính xác/nhiễu của từng rule, ghi nhận bug bị sót (`rk audit note`) và đề xuất kế hoạch cải thiện cho tháng sau. |
| **Đa nền tảng (Multi-Harness)** | Chạy qua CLI độc lập (`rk`), Claude Code (`~/.claude/skills/rk-*`), Antigravity Plugin (`~/.gemini/config/plugins/review-kit/`), và Codex / `.agents/skills/`. |

---

## Bắt đầu nhanh

### 1. Cài đặt (Đa nền tảng)

Chỉ cần **Python 3.9+ chuẩn** (không cài thêm bất kỳ package bên thứ 3 nào).

```sh
git clone https://github.com/<your-org>/review-kit.git ~/Documents/review-kit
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
rk verify --slice "$RUN/slice.json" --probe "$RUN/probe.json" --quality "$RUN/quality.json" --brief-md "$RUN/ticket-brief.md" --out "$RUN/review.json"
rk render "$RUN/review.json" --open
rk export "$RUN/review.json" --format sarif --out "$RUN/review.sarif.json" --fail-on critical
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

