# Changelog

All notable changes to Review Kit are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

The AI reads the documents of a pull request, and not only an extract of them. Every document that was found is read, or it is named with the reason why not. A review answers two questions: does the change use the data that the spec names, and does the largest input finish in time. And each AI gets only what it needs, because it pays again for all that it has read with every step that it takes.

### Before you upgrade

- **Run `rk install link --apply` again.** In Claude Code, each lens now runs in an agent of its own, `rk-lens`, and this command links it into `~/.claude/agents/`. Without it the review still works, with general agents. These begin with the descriptions of all your tools and skills: about 40,000 tokens each on one machine, where `rk-lens` begins with 3,000.
- **The requirements are no longer in `llm-pack.json`.** They are in `spec-pack.json` next to it, with up to 24,000 characters of the texts of the documents (`max_document_chars` in `discovery_limits`). Only `rk-biz` and `rk-brief` read that file. Copies of the skills outside the kit need an update.
- **The business grade of the same review can be another one.** Only the requirements about the change count, and each defect costs once. Before, a workbook with all screens of a product could mean 0 of 100.
- **The limits for reading are higher:** 10 tickets (4 before), 8 issues (4), 30 pages (8), 12 searches (6), and 4 pages whose child pages are looked up (2). If your profile sets a limit, yours counts.
- **A review with an unread document is not ready to approve.** When nobody could read the ticket, or a document that the pull request or the ticket links, the verdict is `APPROVE_WITH_NOTES` at most. This also holds for your sample cases of `rk eval`: when the title of a case names a ticket, put the key of the ticket into its `spec_markdown`, or expect the other verdict.
- **Without `twg`, an agent has more to ask.** `mcp_handoff_queries` now also has the searches, the comments of the tickets, and each part of a design, each with a file name in `save_as`. Copies of the skills `rk-spec`, `rk-orchestrator` and `rk-biz` outside the kit need an update.
- **`recommended_ssot_docs` in `llm-pack.json` are whole paths,** and only of files that exist. The names without a file are in `ssot_docs_not_found`.
- **Findings of your own rules can stop counting.** When `rk-judge` disproves a finding of `custom_rules` or `custom_probes` and gives a reason, the scores and the verdict leave it out. The finding stays on the page, and `--fail-on` still stops on it. Findings about security and business always count, and so do those of a probe that passes `custom_rule=False`.
- **`rk verify` prints new warnings:**
  - when a lens file has no list `data_sources` (`rk-biz`) or `input_limits` (`rk-audit`). Copies of these two skills outside the kit need an update.
  - when a row has an ID that the spec does not have and a requirement has no answer, or when it has a status that the kit does not know.
  - when no result of `rk-biz` names a document of the pull request. Nobody knows then whether the lens compared the change with it. `rk-biz` can also say in `not_about_this_change` that a document is about something else.
- **`max_total_spec_requirements` is 60 now, and was 120.** It does not count the requirements of the ticket and those with an ID. `max_reqs_per_primary_doc` no longer cuts the ticket of the pull request, the pages and designs that the ticket links, and the files of `--doc`.
- **An issue that the pull request only mentions counts less.** Of several GitHub issues, the spec is the one that the pull request closes, or else the one that it links. Each of the others keeps at most 15 requirements (`max_reqs_per_background_doc`).
- **A spec that nobody compared is an open point.** Before, the review ended with `LOOKS_GOOD` when `rk-biz` did not run or answered nothing about the documents. Now it ends with `APPROVE_WITH_NOTES`, also when the lens calls all documents of the pull request not about this change. A spec in prose gets a grade too, from the rows of the lens that name a place in it.
- **A difference from the spec is an open point, also without a finding.** A business case or a field with the status `DRIFT` or `MISSING` only cost points before. Now such a review ends with `APPROVE_WITH_NOTES`, and not with `LOOKS_GOOD`.
- **The spec counts for more pull requests.** A ticket or a design that is only prose starts `rk-biz`, also when only a search found the design and it names the new code. A small pull request with such a document gets the `standard` tier. The ticket can also stand in the description, in a comment or in a commit.

### Added

- **`rk-biz` and `rk-brief` read the text of the documents,** with the place of each line. Before, they got only the sentences in which a pattern recognised a requirement, and nothing said that there was more. When there is no room for everything, the parts closest to the change stay, and the pack counts the lines that are left out. `spec-texts/` in the folder of the run has each document as a whole.
- **`rk find <run> <name>` shows where the documents have a name of the code.** It knows `order_id`, `orderId` and `Order ID` as one name. The lines closest to the change come first, each with its place to cite. For such a place it shows what stands there, also for several or a range of them, and however an AI writes them: `md:refund.md#L3, L9`, `Refund (900) line 3`, `Order list!A2`.
- **`rk-lens`, a lean agent for Claude Code,** runs one lens with only the tools that it needs, and without your instruction files.
- **`llm-pack.json` says where the code of each repository is,** and which commit is the change (`clones`). In another repository it is the version that the `go.mod` of the change names, or else the default branch as it was when the pull request was last updated, so that all lenses read the same code. Before, each lens had to be told the folder or to look for it, and could read the code of another branch. When a clone does not have the commit or the version, `rk prepare` prints the command that gets it.
- **`rk candidates <run>` writes the list for the judge:** the findings that it has to check, and all others in one line each. Before, the judge read all files of the lenses for a few findings. The command also says when nobody has to start the judge.
- **One defect is one card, also when two lenses describe it with other words or in two files.** The judge names the other finding in `duplicate_of`. The card has the worst severity of them and is as sure as the surest, and the headline and the scores count it once. The card and the comment for the author name each line of it, and the next round follows each line by itself. A search for the ID of any of them finds the card.
- **The page shows the severity that the judge suggests** when the finding is one that the judge may not change, such as one about security or business. The headline says how many of them the judge rates lower, and the scores follow the judge. The verdict and `--fail-on` do not.
- **`rk-biz` names once what is not about the change.** A document often describes more than one screen. The page shows these requirements and documents apart, each with the reason, and neither the score nor the open points count them. What the ticket asks cannot be set aside: it stays an open point.
- **One scale for the severity,** the same for all lenses and for the judge: how bad it is when the finding is true. A doubt lowers only the confidence. Before, no skill said it, and a lens that was not sure wrote `LOW`. The skills also say that a finding below a confidence of 50 is dropped, and `rk verify` names each one.
- **Data that a document describes in another way is never a small remark.** When the change reads one file and a document names another one, the finding is at least `MEDIUM`, and the overview asks the author whether that is intended. This also holds when a second document agrees with the code: only the author knows which one is right. Each defect has a question of its own. One about another file or table comes first, and one about another way to use the same data, such as a filter, after those with a high priority.
- **One row counts the fields of the spec that `rk-biz` did not compare,** and names the closest to the change.
- **What nobody could read is named with the reason:** on the page, in `spec-contract.json` and for the lenses, and in the terminal when the pull request or its ticket links it. That includes documents over a limit, searches that failed or were cut, and what is missing in a document that was read, such as a picture.
- **Tickets, issues and links are looked for in everything that people wrote about a pull request:** also in comments, in remarks next to the code, in commits and in the sidebar of GitHub. A ticket comes with its comments, its sub-tasks and the tickets that it names, and a page with its comments.
- **What does not exist gives its place to the next one,** be it a ticket, an issue, a page or a design, and a link that somebody has struck out comes after all others. Before, `~~Fixes #12~~` made the issue 12 the spec of the pull request.
- **An agent with an MCP gets a list of all that it can ask for.** What only `twg` can look up, such as the pages below a page, is named. `rk investigate` makes the list, also for servers of before 2026, and reads the answers in whatever form they were saved: blocks of the protocol, JSON, HTML, Markdown, the code or the outline of a design.
- **More kinds of files:** Word (`.docx`), HTML, saved mails, pages that Confluence exports "to Word", SVG, YAML, CSV with tabs or semicolons, and Japanese text in Shift-JIS, EUC-JP or ISO-2022-JP. In a workbook, text boxes, comments and lists of allowed values are read too. The letters of another old encoding, such as those of a CSV from a German or Vietnamese Excel, are a guess, and the page says so.
- **Repositories that nobody searched are named.** When a repository has no clone on this machine, or a search failed, the page no longer looks as if nobody used the changed operation.
- **A test guards all this.** It puts one word into every part of every kind of document, and runs the kit with each limit at its smallest value: with `twg`, and with an agent that uses an MCP.
- **`rk-biz` compares each file, table and API that the change reads or writes with the spec.** Another source than the spec names is a finding, and costs 10 points of the business score.
- **`rk-audit` compares the largest input of each entry point with the time limit.** It counts all the work until the caller has the answer, also in code that the diff does not touch. When no document and no line of code states one of the two numbers, the overview has a question for the author. The lens does not guess.
- **`rk spec` lists the data files and tables that the design names and the diff does not,** each with up to three sentences. It reads plain text, tables, spreadsheets, and the part of a page that was cut.
- **Pages that only a search found count too,** because a ticket often does not link its design. Their sentences carry a mark. They count when the page has at least three names of the new code, or when the sentence has a word of the title, or of the path or the function that the change is in.
- **The overview asks the author about a file that only the design names,** such as `preview.csv` for a pull request about the preview, unless the author already reads this name in a finding of at least `HIGH`. Two documents can name two files for one step, and a lens can then see no difference, or only note it for the reviewer. The change has to use another data file, every part of the name has to be about the change, and the document has to be one of the change or to have a name of its code. The question quotes a sentence, and code or a diagram only when there is nothing better. It is the first one, also when `rk-brief` asks it.
- Sentences with a limit, such as "up to 2 GB", reach the lenses, also when they are no requirement or when their requirement did not fit. How long people work on the ticket comes last.
- The page says next to a document when it was read in part, when some of its requirements had no place ("15 of 45 requirements kept"), and when no result of the AI names it.
- The documents that the AI calls not about this change, those over a limit, and those that only stand around the change are a number each on the page. A click opens the list, with the reason of the AI. A name that is too long is cut, and the tooltip has all of it.
- `rk verify --out` prints the path, the verdict and the number of findings.
- The Cockpit lists the data sources and the largest inputs next to the requirements.
- `rk export --format markdown` says what the change does, whether the description of the pull request is right, what to ask the author, where the code differs from the spec, and which documents nobody read. Each finding has its ID, and a severe one its reason.
- `rk eval` prints the reason when a sample case gets another verdict than it expects.
- The profiles guide describes `discovery_limits`, where `ssot` looks for documents and team rules, the pattern for ticket keys, and how to state a time limit once for all reviews.

### Changed

- **What is closest to the change gets the places first,** when the documents state more requirements than there is room for. It is compared by the names of the new code, and by the words of the title, the files and the functions. Before, the places went by the order of reading, so that a long page of an older ticket could push out the whole design. The ticket of the pull request stays in any case.
- **The same holds for the tickets, issues, pages and designs that are read.** What the pull request, its ticket or its issue links itself comes first, and what you name on the command line. Then comes what is closest to the change: of a workbook with many screens, the rows of this screen. What the documents only link for other screens comes last, and is no gap in the spec when nobody reads it. Before, the places went to the first links of a document, so a workbook with many links could keep the design of the ticket from being read.
- **A requirement that several documents state in the same words belongs to the closest one,** the ticket first. Before, it belonged to the one that was read first. `also_in` in the contract names the others.
- A design has the name of its frame and the number of its layer, such as `Figma Shop: Checkout (1:2)`. All designs of one Figma file had the name of the file before.
- Two files with one name have their folders in it: `buyer/spec.md` and `admin/spec.md`.
- The place of a row in a table of a page is its line, `confluence:900#L33`. Before, it was `confluence:900!R33`, and no line of the text had that place.
- A page that only the epic or a linked ticket links ranks below the pages of the ticket itself.
- Within a document that is cut, lines with an ID, with rare words of the diff, or with a limit stay first.
- Only a cut in a document of the pull request itself is a warning in the terminal.
- The other lines of a problem stand next to its place, and in the comment for the author. Before, they stood only at the end of the reason, such as `(also on line 44)`.
- The questions for the author are in the order of their priority. Those about a missing limit or another file no longer stand below questions about small findings.
- The first thing to check names each reason once why documents were not read. It has their titles, and not their addresses. A design has the words of its link or its row in a table as its name, there and in the list next to it. Before, it named three documents, and many designs over a limit could hide the page that nobody may open.
- In `ticket_key_pattern` and `screen_id_patterns` of a profile, `\w` and `\b` know ASCII letters only, so that a name can stand next to a Japanese word. And `\b` is also between a name and an underscore.

### Fixed

- **Documents that got lost without a word:**
  - `twg` gives agents a summary of a long answer, with the name of a file that has the rest, and the kit did not know that. It asks for the whole answer now, and reads the file when an older `twg` still names one.
  - A name that somebody pasted into a page with a backslash, such as `ORDER\_EXPORT`, was not recognised, and a search for it found nothing.
  - Pages about the screens and operations of a change were only searched for when the profile has a `space_key` or `folders`, and nothing said so. A profile of `rk init` has neither. Now the whole site is searched then.
  - The search for the key of a ticket stopped after 8 hits, and one for a screen after 6. Nothing said that there may be more. The first one takes 20 now, and a search that may have more says so.
  - The pages below a page that a search found were never looked for, and a page could lose its place to the pages below another one.
  - A hit of a search counted only when `twg` called its source `confluence`, `jira` or `google-drive`. Now its address says what it is, and a hit that the kit cannot use is named.
  - From the third design on, only an outline was read, and nothing said so. The saved comments on a design replaced the design itself.
  - What designers write for developers in a design was not read: annotations, the note next to a status, descriptions of components, links, where the prototype leads to, the arrows of a board, the names of sections and screens such as "Refund, managers only", the variant of a component, and what a comment said that is resolved now.
  - One damaged workbook, one address such as `http://[acme`, one value in an answer of Jira, Confluence or Figma that nobody expects, or `null` as a limit in the profile stopped the whole review. Now it costs only the document that it is about, and that one is named.
  - A key such as `PAY-404` that is no ticket took the tickets with it that were asked for in the same call, when `twg` is older than 1.3.5. Now each is asked for on its own then.
  - Of a ticket and a page only the fields that the kit knows were read: not the steps of a test, a number or a day in a field of the team, a reply to a reply, or comments in another form. Now everything that people wrote there reaches the lenses, and what the kit does not expect stands under "Also in the answer".
  - A JSON file with a `key` and a `description`, or an `id`, a `title` and a `body`, such as a list of errors or the description of an API, was taken for a ticket or a page, and the rest of it was gone.
  - An answer that says itself that it is cut or goes on, for example with `hasMore`, looked complete.
  - `<!--` in code, as in a rule about templates, hid the text up to the next `-->`.
  - The numbers that Word puts before the paragraphs of a list, such as `2.1` or `AC-2`, were not read, so nothing in the document had the name that others call it by.
  - A workbook that was saved as "Strict Open XML", one with only pictures, and a design that somebody had deleted in Figma counted as read. A formula that no program had calculated was an empty cell.
  - Of the documents, settings and templates that a pull request changes itself, such as `docs/orders.md` or `config.yaml`, the lenses got only the names. Now they get the changed lines, after those of the code. What a diff does not show, such as a new Word file, is named with the reason.
  - `ssot.local_spec_dirs` was searched for Markdown only, and not in the folders below. In the list of `ssot.external_sources` only a heading with two `#` counted, and not a table, another heading or a line with the ticket.
  - The documents were gone when a step ran once more and its command did not name them again: all of them in `rk pack` and `rk verify` without `--spec`, and the files of `--doc` in `rk spec` and in the next round of a review. A run folder of `rk prepare` now keeps what it was given and what it found.
  - The ticket of a pull request was not mentioned when nobody looked it up, because the profile has no Jira or `--no-investigate` was used, and another document was found. Such a review could end with "ready to approve". Now the ticket is named with the reason, unless a file is about it.
  - Of a contract that is given with `--doc`, the criteria of a requirement and the cases of a rule did not reach the lenses, and all its requirements belonged to one file. Now it says the same as its documents did.
  - `--jira-key`, `--confluence-id` and `--figma-url` said nothing when nobody could look up the ticket, the page or the design, for example because `twg` is not installed or the site is not known. The same was true for `Fixes #70` when the profile switches `trackers.github_issues` off. A key in small letters, such as `pay-7`, was dropped; now it is the ticket `PAY-7`, also in a link.
  - The documents with the rules of the team were named with a path that a lens could not open.
  - Whether a linked document was read depended on where the link stood. Links in a design, in a file of `--doc` or of `ssot.local_spec_dirs`, and in the new lines of the diff were not followed. Now a link counts everywhere, and the documents of the change itself come first when a limit is reached.
  - Links in tables, the short links of Confluence (`/wiki/x/…`), links without the name of the site (`/wiki/…`, `/browse/…`) or without `https://`, two links with only a comma between them, and links that Google, Outlook or Slack had wrapped were not followed. A file that a document links by its place, such as `../limits.md`, was not named.
  - A name right next to a Japanese word or an underscore was not found: `詳細はPAY-7を参照` and the branch `PAY-7_orders` named no ticket, `画面SCR-012を開く` and `SCR-012_注文一覧.xlsx` no screen, and `#70です` no issue. The patterns of a profile had the same problem, and one such as `(PAY|ORD)-\d+` found only `PAY`. The screens that a Jira ticket names were looked for without these patterns.
  - `rk prepare --git-range main..feature/PAY-7` looked for the ticket of the branch that was checked out, not of the one in the range. For a commit id, it is the branch that ends there. When there are several, none of them counts, and a warning names them.
  - A ticket that only the branch names, in small letters as in `feature/pay-7-orders`, was not looked up, and nothing said so. `upgrade/node-20` looks the same, so nobody misses it when Jira does not know it.
- **A requirement stays on the page until `rk-biz` has an answer to it.** When no row of the lens had an ID of the spec, for example because it numbered the requirements itself, all of them were gone and the review looked clean. One row can also answer several requirements now, as in `REQ-02–REQ-05`.
- **A row with the status `N/A` stopped `rk verify`,** and one without a status gave a clean change the grade F. Both are open points now.
- **A place in a document is a source in whatever form an AI writes it,** such as `Refund (900), line 24`. Before, the page called it invented when it was not written as in the spec.
- **Ticket keys with digits, such as `P2P-34`, are recognised,** and so is a name such as `API-12` at the beginning of the title. A screen such as `SCR-012` no longer takes the place of the ticket, nor do many of them those of the tickets that it links.
- **A value in a document stays what it is.** 10⁶ was read as `106`, a date in a workbook as `46366`, and `30 days` as `30` when the format of the cell has the unit. A backslash that somebody typed was gone, so `^\d+\.\d{2}$` was another pattern. The formats of a workbook that show other words for zero, below zero or on a condition, more than 24 hours, or digits in groups are read as people see them. Words that people struck out no longer become requirements.
- **A credential right next to a Japanese word is masked,** and so is each one in a line with several. `トークンはghp_…です` was not, and of `password="…" old_password="…"` only the first one was. And a rule about passwords, such as `password: 8〜64文字（英大文字A-Z必須）` or `password: required|min:8`, is no password any more.
- **One defect that several lenses report is one finding.** Each lens gives its findings rule names of its own, so one defect took up to three rows and cost points for each. Two findings become one when one title says all that the other says, with the same names and numbers. In doubt both stay, and so do findings about security or business. The page names what was merged, and the next round compares each of them by itself.
- The name of a product, such as `BigQuery`, no longer counts as a name of the new code, and a name begins at the start of a word: `MailServer` was `ailServer` in the pack.
- The sentence that `rk-brief` writes about a design reached the page only under one name of the field, and a design that it did not name was gone. Designs of two Figma files with the same layer number, such as the first page of each, were taken for one. And the number of labels next to a design was that of all designs of the screen.
- The lenses read 20,000 characters of the description of a pull request, and not only the first 1200. Authors paste a spec there, and what is still open is often at the end. Several pull requests share 40,000 characters, and each has at least 4000. Of the comments, the newest are whole, up to 20,000 characters, and the others are counted. Before, the lenses got the first 300 characters of the first five.
- **The limit for Low findings (`low_cap`) hides only small remarks:** those about style and tests, and what a scanner reports. A Low finding that says what can go wrong stays in the list. Each of the others opens on the page with its reason. Before, any of them could be gone, and the page said only how many there are.
- The tokens of a pack were counted too low, with 3.8 letters for one. By 5,554 results of tools, the models need one for 2.4 letters, and 1.4 for a sign of Japanese. So `rk prepare` and `rk audit` show about 1.6 times as many for the same pack.
- `REV-SQL-UNSAFE-WRITE` and `SEC-LOCKFILE-TAMPER` report at most five places of a file. The last one now says in which lines the others are. Before, nothing said that there are more.
- The title of an unreleased protobuf pin has the whole version, with the whole commit id.
- The headline of a review does not say "0 CRITICAL" any more when a missing requirement is the reason for the verdict.
- A business case or a field on the page had no title, and a requirement showed only its number, when `rk-biz` wrote short names such as `rule` and `expected`, or did not repeat the text of the spec.
- The page listed each ticket and page of Atlassian twice, as a link and as the saved file.
- `AC-1` of the ticket and `AC-01` of a page are two requirements. When `rk-biz` reported only one of them, the page did not show the other.
- `rk verify` refused the file of a lens that wrote `comment_kind: "issue"`. The skills now name the four words that it accepts.

## [3.6.0] - 2026-12-23

The review page is one frame with one decision at a time, and what an AI says about a pull request names its source.

### Before you upgrade

- **Gates that passed can fail** for a backend in TypeScript or JavaScript. Files such as `refund.service.ts` are reviewed as code now, so `--fail-on high` also sees the findings in them.
- **Steps in `review.json` have another form.** An entry of `ticket_brief.biz_summary.user_flow` is an object with the field `action` now, and not a text. Without `rk-brief`, `user_flow` and `data_flow` are empty.

### Added

- **The business flow, the rules, the technical change and the impact show where each line comes from.** `rk-brief` and `rk-impact` name a source for every step and rule: a requirement, a line of the diff, or a pull request. A click on it opens the code, also code that was removed, or the requirement. When files of several pull requests fit, each one has a link.
- `rk verify` looks these sources up. It prints a warning for one that does not exist, so that the agent can correct it. It cannot tell whether a source says the same as the line: that is for you to read. A place outside the diff, which `rk-impact` can name, is not looked up; the page says so when you point at it.
- Only a line that needs a check carries a mark: a guess without a source, a change that the diff does not show, or a rule that only the code has. The title of the section counts them. `ticket-brief.md` has the same marks.
- A step says who does what, what they get, whether that is new, changed, removed or the same, and how it was before.
- `rk-impact` reports the kinds of existing data that the change treats differently, such as old rows with `NULL`, and what happens at the release: the order, how to undo each step, and what cannot be undone.

The prompts of `rk-brief` and `rk-impact` use ideas from [pstack](https://github.com/cursor/plugins/tree/main/pstack) (Lauren Tan), [skills](https://github.com/mattpocock/skills) (Matt Pocock), [ECC](https://github.com/affaan-m/ECC) (Affaan Mustafa), [agent-skills](https://github.com/addyosmani/agent-skills) (Addy Osmani) and [superpowers](https://github.com/obra/superpowers) (Jesse Vincent), all under the MIT licence.

### Changed

- **The Review Cockpit is one frame instead of five tabs.** The findings are on the left, the code at the line of the open finding is in the middle, and why it matters stands on the right, above the decision. A decision opens the next finding. The same list also shows the requirements and the files.
- **The Cockpit opens with an overview:** what the pull request does, what to check yourself, what to ask the author, and which documents could not be read. The rest of the data is in closed sections below it.
- The board keeps up to 1000 diff lines of a file, also of a test file. Before, it kept 240 and 60.
- The Markdown copy lists every finding. Before, it stopped after 30 without saying so.
- `#finding/<id>` at the end of the address of the HTML file opens that finding.
- The Cockpit lists the results of an AI lens or the judge that did not fit the diff. Before, only `rk verify` printed them.
- "Checked as safe" lists only what has a proof. The rest stands under "Not proven".
- Without `rk-brief`, the overview leaves out what it cannot know. Before, it repeated the list of layers as the data flow, and the number of files as the scope.
- The overview keeps its open sections and its place while you look at a finding, a requirement or a file.
- The page fits windows down to 720 px without scrolling as a whole. Below that, its parts stand under each other.
- The three figures of the README and of `docs/architecture.md` are drawn again: what Review Kit is made of, who does what in each stage, and what the AI gets to read. The old ones still showed version 3.2, 7 stack packs and 12 skills.

### Fixed

- **TypeScript and JavaScript of a backend is reviewed as code.** In a repository with `role: backend`, files such as `src/modules/refund/refund.service.ts` were counted as "Tests & Docs": last in the reading order, with a shortened diff, and without rules such as `REV-SQL-INJECTION`. The default profile now also knows the file names of NestJS (`*.service.ts`, `*.repository.ts`, `*.entity.ts`, `*.controller.ts`, `*.resolver.ts`, `*.gateway.ts`, `*.dto.ts`, `*.guard.ts`).
- Reloading the Cockpit lost every decision. The browser now keeps them for this run of the review, also when two tabs show it. Inside Lavish a page cannot save anything, and the panel says so.
- Dismissing a finding sent its draft comment as the reason, and `rk action` wrote that to `feedback/dismissed.jsonl`. The Cockpit now sends a reason only when you typed one.
- Without Lavish the main button only showed a hint. It now downloads the decisions as a file with the time in its name, and shows the `rk action` command for that file.
- The copy buttons did nothing inside Lavish, which gives a page no right to use the clipboard.
- The diff of a file on the review page showed credentials that the text of a finding masks. It masks them too now.
- The code excerpt of a finding just below a private key showed the last lines of that key.
- A masked private key took the place of all its lines, so the lines after it had wrong numbers. And after code that only names the first line of a key, everything was masked.

### Removed

- The Cockpit loads nothing from the network any more. It fetched seven modules from `esm.sh` and used none of them. `#offline` has no effect now.
- The heat map of the layers, the bar of changed lines and the drawing of the repositories. The overview lists the connections between repositories as text.
- Some details of the old tabs: the priority of a question for the author, how many scanner findings were outside the diff, the counts per CWE, the risk of a call trace, and the evidence tier of a safety fact. They are still in `review.json`.
- The filter buttons and the floating table of keys. The search field finds a category, a rule, a CWE or a file, and `?` opens the keys in the overview.

## [3.5.0] - 2026-12-22

A review now says what it did not check, and a pull request can no longer hide files from its review or run code in it.

### Before you upgrade

- **A profile inside the repository under review is not trusted.** Review Kit ignores what could run code, hide files or choose a tracker in `<repo>/.review-kit/profile.json`, and prints what it ignored. For a repository that you control, pass `--trust-repo-profile` or set `REVIEW_KIT_TRUST_REPO_PROFILE=1`; do not do so in CI that reviews forks. See `SECURITY.md`.
- **A folder needs `./`.** `--profile team` finds only known profiles. For a folder, write `--profile ./team`.
- **Rules that only match text are now HIGH** instead of BLOCKER or CRITICAL: `FE-UNSAFE-HTML`, `INFRA-GHA-INJECTION`, `PY-UNSAFE-EXEC`, `REV-LIKE-ESCAPE`, `REV-SQL-DESTRUCTIVE`, `REV-SQL-INJECTION`, `REV-SQL-UNSAFE-WRITE`. `--fail-on critical` does not stop on them any more; `--fail-on high` does.
- **Gates that passed can fail.** `rk prepare --fail-on` now works without `--ci`; before, it always exited with 0. `--fail-on high` also fails on code files that could not be read, on code behind a long run of white space, on a change of the review profile that the review uses, and on findings of an earlier round that nobody confirmed as fixed. `rk eval --strict` fails when one case fails.
- **Dismiss once more:** the titles of `REV-SQL-UNSAFE-WRITE` and `INFRA-TF-PUBLIC-CIDR` have changed, so findings that you dismissed come back once.
- **Exit codes:** 1 means that a gate failed, 2 that the command could not do its work. `rk profile` and `rk doctor` refuse arguments that they do not know.
- **`rk prepare --git-range` and `--staged` look up dependencies on OSV.dev**, as reviews of a pull request do. They send package names and versions. `--offline` or `--sca off` turns that off.
- **Names have changed.** A draft preview is called `draft-review-<owner>-<repo>-<number>.json`, and the id of a review of several PRs ends with a short hash. When a run folder is used for the next round or for another diff, the older results move to `previous-round/`. `rk eval --json` calls the share of wrong findings `false_discovery_rate`, which it always was, instead of `fpr`.
- **Git caches of `rk triage --check-conflicts` have the owner in their path.** The old folders `cache/git/<repo>.git` in the state directory are not used any more; you can delete them.
- **A profile can be refused.** The error names the rule or the file.
  - The severity, evidence tier, confidence and track of a custom rule must exist.
  - Its regex must not contain a loop that can match one text in several ways, for example `(\d{1,3})+` or `(.|\s)*`. Write `\d+` or `[\s\S]*` instead. The rule `ACME-FE-DS-BARREL` of the example profile had such a loop: if you copied it, copy it again.
  - A file in `custom_probes` must exist and run without an error.
- **Internal functions and patterns that nothing used are gone.** This matters only for a `probes.py` that imports them, for example `synthesize_review_board`, `resolve_home_path` or `extract_added_dependencies`.

### Added

- `REV-UNREAD-FILE` reports a changed file whose changes nobody can see: too large for GitHub, binary content, or a submodule that moved.
- `SEC-REVIEW-CONFIG` reports a pull request that changes how it is reviewed: the review profile, or settings of a scanner such as `.gitleaks.toml` and `.trivyignore`.
- `llm-pack.json` starts with the files that have a HIGH or worse finding, and shows the code around the findings of a long file. Before, a lens or the judge could get a finding without its code.
- A lens can confirm that a finding of the last round is fixed: `resolved_prior_findings`.
- A requirement that `rk-biz` did not report on is listed as UNVERIFIABLE instead of left out.
- PGP private keys, AWS secret keys and more token formats are recognised.
- `schemas/contracts.md` shows a complete lens file, and the skills name every field that a finding needs.
- A golden eval case can list its exact findings in `expected_findings`: severity, rule, file and line.
- `rk profile list` and `validate` accept `--json`.
- CI checks every change with ruff, mypy, a minimum test coverage, Python 3.10 and 3.14, and an installation with pip. `make static` and `make coverage` run the same checks locally.

### Changed

- OSV.dev is asked in parallel: 75 dependencies take 7 seconds instead of 44. When it stops answering, `rk` gives up after three time-outs.
- Deployment files, CI pipelines of all common systems, Kubernetes objects in any folder and web server configuration are reviewed as "Authz & Infra", and migrations of more frameworks as "Schema". Before, many of them were "Tests & Docs", the layer with the least attention.
- The headline of a clean review names what was checked. A requirement that is only partly met, or not verified, makes the verdict APPROVE_WITH_NOTES.
- Business Accuracy is not graded without a spec, and a requirement that nobody could verify does not lower the grade any more.
- A Firebase web key is LOW. A Terraform rule that opens all ports, but does not show its direction, is MEDIUM.

### Fixed

**Nothing is called clean that was not checked**

- In a large pull request, files were skipped without a word. GitHub shows only so many changed lines per page of its file list, and names the files after them as if nothing had changed. In one public PR this hid 27 of 136 files. `rk` now asks for these files again, in smaller pages.
- Code could be hidden with a NUL byte, behind a long run of white space, or in a file whose name looks generated. Generated code is now read by the rules for credentials, hidden characters and dangerous calls. A new Go or Python file is generated only when its generator has signed it.
- A rule reads the first 4,000 characters of a line. Longer lines of code are now named.
- A change of packages in `pom.xml`, Gradle files, `Cargo.toml`, `Gemfile`, `composer.json` and other formats that `rk` cannot read is now named. Requirement files with other names, such as `requirements/base.txt` and `constraints.txt`, are read.
- Of a package with many advisories the first ten were shown, not the worst ten.
- pnpm packages without a scope, Yarn Berry packages and everything after the first 400 lines of a lockfile did not reach the CVE lookup. Incomplete answers of OSV.dev were stored as clean.
- Skipped lookups, scanners that failed or are missing, and files that a scanner cannot read turn LOOKS_GOOD into APPROVE_WITH_NOTES.
- Files such as `.env`, `appsettings.json`, `.npmrc` and `*.php` were not scanned for credentials, because their layer was skipped. Security findings in generated files were dropped.
- On macOS, every OSV.dev and Figma request failed with the Python from python.org until its certificates were installed. Those of the system are used then.
- The brief said "ALIGNED" although nothing had compared the description of the PR with its diff. It now says "NOT COMPARED" until `rk-brief` has done so.

**Diffs**

- Lines that start with `++` or `--`, unusual line separators, quoted paths and git settings such as `diff.noprefix` shifted line numbers or lost files. A diff that is not empty but has no files is now an error.

**Second and later rounds**

- A finding that a lens did not repeat was called resolved. It now stays open until its file changes, the file leaves the PR, or a lens confirms the fix.
- A new finding near an open one could take its place, although it described another problem.
- A finding was called resolved when its file was only renamed, after a force-push that did not change the file, or when the dependency lookup was off.
- When a run folder is used again for another diff, also with `--staged` or `--local-diff`, the results of the older one are set aside. Before, a verdict about the old `F-01` could drop the new `F-01`.
- `rk verify` finds the earlier board after the run folder has moved. When the board is gone, it says so instead of starting from zero.
- `--auto-since` did not work with a reused run folder, as the README shows it.
- Dismissing a finding could hide a different one of the same rule.

**Findings of the AI lenses**

- Two different problems within five lines became one card, and nothing showed the second one. Findings are merged only when they report the same problem, and the card names the other lines. This also applies to credentials on neighbouring lines and to vulnerable packages in one manifest.
- A finding was dropped, or lowered to LOW, because of how its place was written: a path with a space or a backslash, `user.go:39`, the line `L39`, no line, or a confidence of `0.8`. `rk verify` now warns when it drops or lowers a finding that does not fit the diff.
- `rk verify` ended with an internal error, or the cockpit stayed empty, when a model wrote `null` or a text instead of a list. A field of the wrong type is now named, with its file.
- A row of the requirement table could link to the finding of another lens. What `rk-impact` reports about callers and safety was not shown.

**Judge**

- One verdict was applied to every finding with the same id, also to those of another lens, and `new_severity` was ignored. A verdict that matches no finding, or several, is now a warning.
- The judge can no longer drop or re-grade the finding of a scanner. A snippet that a model made up is replaced with the real code.

**Tickets and specs**

- `rk prepare` crashed whenever it found a spec, and a PR whose only spec was a Jira ticket got `NO_SPEC`.
- A ticket or page that cannot be read is named with the reason. Before, it looked as if no spec was linked. The second round reads tickets again instead of using the text of the first.
- Criteria were lost or cut: wrapped list items, items below a sub-heading or a bold heading, long documents, table columns, Given/When/Then (also in a `gherkin` code block), task lists of Jira and Confluence, and lines that start with `AC1:` or `AC 1` instead of `AC-1`.
- Headings in Vietnamese, such as "Yêu cầu" and "Tiêu chí nghiệm thu", count like those in English and Japanese.
- Template comments and "Out of scope" items became requirements, also those after a `<!--` that is never closed. GitHub shows nothing after it.

**Rules**

- Rules read whole statements instead of single lines. They find SQL that is built over several lines, `TRUNCATE` and other drops in migrations (also Alembic, Django, TypeORM, Knex, Sequelize and Rails), credentials without quotes in `.env`, YAML and Dockerfiles, open CORS in FastAPI and Go, and pull request code that a `pull_request_target` workflow checks out.
- Credentials are also found with a type (`password: string = "…"`), as the fallback of an environment variable (`process.env.DB_PASSWORD || "…"`) and in a web address (`https://user:…@host`).
- A `DROP TABLE` was skipped when a comment above it began with "rollback", or when the file had a name like `0008_down_payment.sql`.
- Code after a closed comment on the same line was not checked. `unquote` and `unescape` counted as protection against injection.
- Every `UPDATE` or `DELETE` without `WHERE` is reported under its own title. Before, only the first one of a file was, and dismissing it hid the others.
- No longer reported: funding links in npm lockfiles, `sh -c` with a constant script, `LIMIT 1`, `rel="noreferrer"`, constant table names, methods that are only called `eval` or `exec`, `yaml.load` with a safe loader, `egress` rules, workflow values passed through `env`, migrations in test folders, and the merge conflict of a pull request that is already merged or closed.

**Rules of your project**

- A custom rule with `"confidence": 0.9` never reported anything, and one with the severity "Major" became MEDIUM. Fractions are now read as percentages, and unknown values are refused.
- An error in `probes.py` was called a bug in Review Kit. The message now names its file and line. A probe file that does not exist was skipped without a word.

**Several pull requests**

- When two PRs of one repository changed the same file, findings dropped to LOW and comments were skipped. The changed line now decides which PR a finding belongs to.
- One comment on a line outside the diff made GitHub refuse the whole draft. It now goes to the text of the review.
- After a failed draft, `rk action --apply-draft-review` goes on with the missing ones.

**Decisions of the reviewer**

- An agent often writes `decisions.json`. With `"note": null`, `rk action` prepared a comment with the text "None", and a line such as `"12-14"` ended in an internal error. Both are read as they are meant.
- An id that the review does not have, or an unknown disposition, is now named and skipped. Before, a dismissal without effect was recorded.
- Decisions about another review are refused, because their comments could end up in the wrong pull request.

**Triage and cockpit**

- A removed SQL comment (`-- …`) shifted the line numbers of the diff below it.
- `rk triage` lost a PR when two owners have a repository of the same name, and called a PR "clean" whose files or checks it could not read. It now lists pairs that it did not test for conflicts, and the page says when there are more open PRs than it shows.
- One repository that GitHub did not show stopped the whole triage. It is now named, and the others are shown.
- A PR from a deleted fork, or from a fork with the same owner, could be taken for the parent of every PR into `main`.
- The keys `c`, `q`, `d` and `f` could change another finding than the one in focus.
- In the monthly audit, the second round of a review replaced the first.

**Onboarding and command line**

- A line break in a title no longer breaks the table of the Markdown export.
- `rk init --refresh` lost roles, `skip_layers` and links that you had made by hand. It now only adds, and lists what it did not find again.
- `rk profile verify-draft` checks up to 250 files in every repository, not 250 in total.
- A repository is linked only when its exact name is used, not a part of it.
- `--repo acme/api` works for local diffs, not only `--repo api`.
- `--lens` and `--doc` accept several files and patterns such as `"$RUN/lens-*.json"`. The skills told the agent to write such a pattern, but `rk verify` looked for a file with that name.
- An input file that is missing or not valid JSON is named in the message. Before, the command ended with a traceback.
- `rk` works when it is installed with pip and started through a link. `rk clean` only offers folders that a run has created.

### Security

- **Code from a pull request.** The profile of the checkout (`.review-kit/profile.json`, or a folder called `default`) could run its own probes and hide files from the gate.
- **Hidden changes.** `-diff` in `.gitattributes`, or a lone carriage return, could make code disappear from the diff. Findings in a folder that is named like an access token were dropped.
- **Text that people do not see.** `SEC-TROJAN-SOURCE` also finds Unicode tag characters, in documents too, and variables whose name is a blank letter. Tag characters can carry instructions to an AI assistant, so they are left out of `llm-pack.json` and of the description of the PR.
- **Requirements from strangers.** Anyone could link a spec with a comment on a public PR. Comments count only from owners, members, collaborators, and the author of the PR or issue.
- **Credentials in local files.** The audit ledger kept several token formats, and a finding next to a token showed it. The scanner, findings, snippets and ledger now share one list. Every value that a rule recognises as a credential is masked.
- **Long lines.** One line of about 20,000 characters could keep `rk` busy for more than 25 seconds. It now takes a fraction of a second.
- **Rules that never finish.** The check of regexes in a profile let expressions such as `(\w|\w\w)+$` pass, with which a pull request could stop its own review. It now examines the expression itself, not how it is written, and no longer refuses harmless ones such as `(?:\w+\s+)*`.
- **Links out of a repository.** `rk init --scan-pack` followed symbolic links and copied text from other folders into the pack.
- The HTML pages have a Content-Security-Policy.

## [3.4.1] - 2026-12-16

### Added
- **Live-PR-Hardened CI/CD & Supply-Chain Security Rules (`packs/stacks/security.py`, `packs/stacks/infra.py`, `core/cwe_catalog.py`):**
  - Added `SEC-GHA-INPUT-INJECTION` (`HIGH`, `CWE-78`) for `${{ inputs.* }}` interpolated directly into `run:` shell commands.
  - Added `SEC-UNVERIFIED-BINARY-DL` (`HIGH`, `CWE-494`) for `curl|wget ... | sh` and `curl|wget -o/-O ... + chmod +x` without SHA-256/signature verification across workflows, composite actions, Dockerfiles, and shell scripts.
  - Added `SEC-GHA-SECRETS-INHERIT` (`MEDIUM`, `CWE-250`) for `secrets: inherit` in reusable workflow calls.
  - Added `SEC-GHA-UNPINNED-ACTION` (`MEDIUM`, `CWE-829`) consolidating unpinned third-party / mutable-branch GitHub Actions (1 finding per file; excludes `actions/*` & `github/*` major tags to avoid alert fatigue).
  - Expanded `INFRA-GHA-INJECTION` (`BLOCKER`, `CWE-78`) to cover `${{ github.head_ref }}`, `${{ github.base_ref }}`, and `${{ github.event.inputs.* }}`, and enriched all `INFRA-*` security findings with explicit CWE/OWASP/Exploit Scenario metadata.
- **Golden Eval & Tests:** Added `evals/core-cases/case-16-security-gha-cicd-hardening.json` and 4 new unit tests in `tests/test_v34_security_engine.py` (**40 total unit tests, 21 strict in-repo golden evals**).

### Fixed & Optimized
- **L2 Layer Classification Blind Spot (`profiles/default/profile.json`):** Promoted `.github/actions/`, `.github/dependabot.yml`, and production `registry|config|policy|rbac|security/*.{yaml,yml,json,toml}` files into `L2` so composite actions and policy configs are never skipped as `L7` tests/docs.
- **OSV.dev SCA Privacy & Latency (`core/sca_checker.py`, `core/security_scanner.py`):** Auto-skips private organization modules (`github.com/<profile.owner>/`, `@<profile.owner>/`, `.internal/.local/.corp` hosts, and `security.private_package_prefixes`) before making any external OSV.dev API request, reporting `private_skipped` in `scanner_status`.
- **LLM Context Token Economy (`core/context_pack.py`):** Compacts 100%-deleted production files (`L3`–`L6` tombstones, `L0`–`L2` bounded 24-line preview), adds explicit `L2_AUTH_REMOVED` security-surface trigger, and extends `TEST_FN_RE` to extract Python `def test_*` and Bats `@test` names into `test_index[]`.
- **CLI Ergonomics (`core/pipeline_runner.py`):** Added `--pr` alias for `--prs`, `--out` alias for `--out-dir`, and a compact `security:` line in `rk prepare` plain-text output.

## [3.4.0] - 2026-12-16

### Added
- **4-Layer Hybrid Security Architecture (Zero Mandatory External Dependencies, Diff-Scoped, FP=0):**
  - **Layer 1 — Always-Active Built-in Diff Security Engine (`packs/stacks/security.py`, `core/cwe_catalog.py`):**
    - Expanded `SEC-HARDCODED-SECRET` (11+ live provider patterns & PEM keys) plus `SEC-CONN-STRING` (DB/broker URIs with non-local passwords) and `SEC-HIGH-ENTROPY-SECRET` (Shannon entropy `>= 4.3` scoped strictly to credential-named variables with placeholder/UUID/hex exclusions).
    - Supply-chain & CI anti-tampering: `SEC-TROJAN-SOURCE` (Unicode Bidi control chars / CWE-1007), `SEC-GHA-PWN-REQUEST` (`pull_request_target` + untrusted PR head checkout), `SEC-GHA-WRITE-ALL` (`permissions: write-all`), `SEC-SUPPLY-CHAIN-HOOK` (suspicious `package.json` install lifecycle scripts), and `SEC-LOCKFILE-TAMPER` (inspects L8 lockfile diffs captured by `diff_slicer.py` for plaintext `http://`, raw-IP, or untrusted registry URLs without un-collapsing lockfiles into LLM diffs).
    - OWASP/CWE sinks across Go/TS/Python/AI: `SEC-TLS-VERIFY-DISABLED`, `SEC-WEAK-CRYPTO` (JWT `alg:none`/no-verify, MD5/SHA1 in tight auth context, Go `math/rand` for secrets), `SEC-CORS-WILDCARD-CREDS`, `SEC-CMD-INJECTION`, `SEC-SSRF-RISK` (cloud metadata IP + request-controlled URL), `SEC-PATH-TRAVERSAL`, `SEC-XXE-UNSAFE`, `SEC-PII-IN-LOGS`, and `SEC-LLM-PROMPT-INJECTION` (`OWASP LLM01:2025`).
    - Canonical CWE + OWASP Top 10 + GitHub `security-severity` catalog (`core/cwe_catalog.py`) auto-enriching all `SECURITY` findings.
  - **Layer 2 — Diff-Scoped SCA, Optional External Scanner Adapters & Universal SARIF 2.1.0 Ingestion (`core/sca_checker.py`, `core/security_scanner.py`, `rk security`):**
    - Zero-install diff-scoped Dependency SCA parsing newly added/bumped packages in `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `go.sum`, `requirements*.txt`, and `pyproject.toml`, querying Google OSV.dev `POST /v1/querybatch` via stdlib `urllib` (privacy-safe package+version only, 24h local cache, clean `--offline` bypass) to emit `SEC-DEP-VULN`.
    - Optional read-only, diff-scoped adapters for `semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `gosec`, `bandit`, and `zizmor` (auto-detected via `rk doctor`, skipped cleanly when absent).
    - Universal SARIF 2.1.0 ingester (`rk security --sarif <file>` / `rk prepare --sarif <file>`) filtering external CI scanner outputs (CodeQL, Snyk, Semgrep, Trivy, Checkmarx) strictly to PR changed hunks with cross-scanner CWE deduplication & corroboration (`corroborated_by[]`).
    - Runs concurrently inside `rk prepare`'s 4-way Stage 0 parallel pool (`investigate` + `probe` + `quality` + `security`).
  - **Layer 3 — Dedicated Security-Surface-Gated LLM Lens (`skills/rk-sec/SKILL.md` — 13th Skill):**
    - `core/context_pack.py` computes `security_surface` (`score`, `triggers[]`, `scanners_ran[]`) and activates `rk-sec` ONLY when PR touches security surfaces (`L2`, API routes `L5`, DB `L4`, auth/crypto, exec/HTTP/IO, dependency changes, LLM prompts, or deterministic security hits) — 0 extra tokens on pure UI/docs/test PRs.
    - Applies Anthropic `/security-review` + Trail of Bits Differential Security Review 3-phase methodology (Trust Boundaries/STRIDE → Sibling Baseline Drift → Semantic IDOR/BOLA/BFLA/Mass Assignment/TOCTOU/AI-Security) with mandatory `cwe`, `owasp`, `exploit_scenario`, and Anthropic-style FP exclusions.
  - **Layer 4 — Exploitability Proof Firewall, Standards SARIF 2.1.0, Cockpit UX & Monthly Security Audit:**
    - Upgraded `skills/rk-judge/SKILL.md` with Checklist #5 (**Security Exploitability & Sanitizer Proof**) to verify source→sink reachability and middleware/ORM guards across built-in, SAST/SARIF, and `rk-sec` candidates.
    - Upgraded `core/exporters.py` SARIF 2.1.0 export with GitHub Code Scanning `security-severity` (`0.0–10.0`), `external/cwe/cwe-*`, `security`, and OWASP tags.
    - Added **Security Layers Coverage Strip**, **CWE/OWASP/Scanner provenance pills**, and **Exploit Scenario** callouts to `assets/cockpit-template.html` (Light & Dark modes), plus monthly **Security Posture & Top CWEs** aggregation in `rk audit`.
- **Expanded Verification Suite:** 36 unit/integration tests + 20 strict in-repo golden eval cases (`15 core + 5 example`, `TP=67, FP=0, FN=0 | 100% F1`).

## [3.3.0] - 2026-12-16

### Added
- **Monthly Audit Ledger & Continuous-Improvement Engine (`core/audit_logger.py`, `core/audit_report.py`, `assets/audit-template.html`, `rk audit`):**
  - Automatically appends privacy-safe, secret-scrubbed `review-kit.audit-event.v1` events to `$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl` (isolated from `runs/`, opt-out via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`) across `rk prepare`, `rk verify`, `rk action`, and `rk profile apply-draft --apply`.
  - Added `rk audit summary|export` (`text`, `markdown`, `json`, and interactive **Monthly Audit Dashboard HTML** with Warm Paper Light ↔ Slate Dark mode, Month-over-Month deltas, Rule Precision/Noise Leaderboard, Zero-Hit Custom Rule detection, Firewall/Spec Health, Risk Hotspots, and auto-generated Next-Month Action Plan).
  - Added `rk audit note --kind missed-bug|noisy-rule|new-rule-idea|ux-friction` to track False Negatives and workflow friction alongside automated precision telemetry, plus `rk audit status` and `rk doctor` ledger stats.
- **17 New High-Signal Zero-Token Rules & New `infra` Stack Pack (`packs/stacks/infra.py`):**
  - Universal Security: `SEC-HARDCODED-SECRET` (`BLOCKER`, high-confidence provider keys & PEM blocks with placeholder exclusions).
  - SQL Safety: `REV-SQL-INJECTION` (`BLOCKER`, Go/Python/TS dynamic SQL interpolation excluding safe tagged templates) and `REV-SQL-UNSAFE-WRITE` (`CRITICAL`, `UPDATE`/`DELETE` without `WHERE`).
  - Go Reliability: `GO-DEFER-IN-LOOP`, `GO-HTTP-BODY-LEAK`, `GO-SQL-ROWS-ERR`, `GO-CONTEXT-TODO`.
  - TS/React Security & Correctness: `FE-TARGET-BLANK`, `FE-EMPTY-CATCH`, `FE-HOOK-CLEANUP`.
  - Python Reliability: `PY-REQUESTS-NO-TIMEOUT`, `PY-SILENT-EXCEPT-PASS`.
  - New `infra` Stack Pack: `INFRA-DOCKER-ROOT`, `INFRA-DOCKER-LATEST`, `INFRA-K8S-PRIVILEGED`, `INFRA-TF-PUBLIC-CIDR`, `INFRA-GHA-INJECTION`.
  - Added `disabled_rules[]` opt-out at both profile and `stacks_config.<stack>` levels.
- **Anonymized Multi-Repo Reference Profile (`profiles/example-microservices/` + `evals/example-cases/`):** Replaces private company configuration with a clean open-source reference profile (4-repo topology, 3 coding conventions, 3 declarative rules, custom `probes.py`, and 5 strict eval cases) plus `SECURITY.md`.
- **Expanded Verification Suite:** 30 unit/integration tests + 16 strict golden regression cases (`11 core + 5 example`, `TP=51, FP=0, FN=0 | 100% F1`).

### Fixed
- **Single-Repo SARIF 2.1.0 URI (`core/exporters.py`):** Emits repo-relative `artifactLocation.uri` for single-repo boards so GitHub Code Scanning maps PR diff annotations cleanly (auto-prefixes `{repo}/` on multi-repo boards or `--prefix-repo`).
- **Round-2+ Delta Local-Branch Isolation (`core/delta_tracker.py`):** Scopes `--auto-since` matching on local diffs (`number == 0`) by `head` branch name and skips generic `"local"` heads so unrelated branches never cross-contaminate.
- **Globstar Middle-Directory Matching (`packs/stacks/__init__.py`):** Expanded `/**/` in `match_file_glob()` so patterns like `**/presentation/**/*.go` match zero intermediate directories cleanly, hoisted declarative regex compilation out of per-file loops, and excluded `https?://` URLs from `extract_import_targets()`.
- **Packaging & Cross-OS Portability (`core/installer.py`, `pyproject.toml`, `core/profile_loader.py`, `core/render_board.py`, `Makefile`):** Moved installer into `core/installer.py` (with thin `install.py` wrapper), added `share/review-kit` wheel `data-files` + `KIT_ROOT` fallback, fixed Windows `os.sep` containment check in `render_board.py`, fixed `unlink` for `outdated-manifest`, and switched `Makefile` to portable `PYTHON ?= python3`.
- **Resilience, Atomic Writes & i18n (`core/rk_common.py`, `core/review_action.py`, `core/findings_verifier.py`, `core/pipeline_runner.py`, `core/cli.py`, `core/context_investigator.py`):** Added crash-safe `atomic_write_text()` and lock-guarded `append_jsonl_safe()`, raised `metrics.json` `recorded_reviews` retention to 2,000, added actionable HTTP 422 pending-review guidance, respected `brand.ui_lang` (`en` vs `vi`) for verdict headlines, added graceful `investigate` degradation in `rk prepare`, caught bad JSON in `apply-draft`, added ReDoS checks for `import_boundary` `re:` specs and Go `leaf_infra_wrapper_regex`, and removed residual runtime brand strings from `context_investigator.py`.

## [3.2.0] - 2026-12-16

### Added
- **One-Shot Concurrent Stage 0 Pipeline (`core/pipeline_runner.py` / `rk prepare`):** Replaces 6 sequential CLI subprocess calls with a single in-process run (`slice` → parallel `investigate`+`probe`+`quality` → `spec` → `llm-pack`, plus optional zero-token `--ci --fail-on`), parallelizing cross-repo consumer greps in `probe_runner.py`.
- **Incremental Round 2+ Delta Re-Review (`core/delta_tracker.py` + `--since-run` / `--auto-since`):** Compares `prev_sha..curr_sha`, classifies findings into `NEW`, `STILL_OPEN`, and `RESOLVED` (with `+-15` line-shift tolerance), and prioritizes delta files in `llm-pack.json` while omitting unchanged Round-1 file patches (`-60–85%` follow-up LLM tokens).
- **Read-Only Local Git Pre-PR Slicing (`rk slice --git-range <rev1..rev2>` / `--staged`):** Enables 1-command local branch or staged diff self-review strictly via `git -C <abs-path>`.
- **Project Golden Patterns & Positive Rule Modes (`coding_conventions[]` + 4-mode `custom_rules[]`):**
  - Expanded `run_declarative_rules` with `require_in_file`, `import_boundary`, and `naming` modes alongside `forbid`, all guarded by a deterministic ReDoS check (`check_regex_safety`).
  - Added zero-token `style_signals` mining in `onboard_scanner.py` (linter rules, observed naming/test/logging idioms, and real `exemplar_candidates[]`), Gate 2 disk grounding for `coding_conventions[].exemplars[]`, and language/layer-filtered `project_conventions[]` injection (~120–250 tokens) into `llm-pack.json` + `rk-quality`/`rk-audit`/`rk-judge`.
  - Seeded 5 verified Mint `coding_conventions[]` in `profiles/mint/profile.json`.
- **CI & Reporting Exporters (`core/exporters.py` / `rk export` + `rk render --format`):** Standard **SARIF 2.1.0**, GitHub-Flavored **Markdown** summaries, and deterministic `--fail-on` CI exit gates.
- **Tricorder Rule-Health Feedback Loop (`rk profile metrics`):** Reads `feedback/metrics.json` to display per-rule precision/dismiss rates with tuning suggestions, surfaces `rule_health` badges on noisy non-protected rules in `rk verify` / Cockpit, and supports opt-in `auto_downgrade_noisy_rules` while keeping `BLOCKER`/`SECURITY`/`BIZ` strictly protected.
- **Review Cockpit UX Upgrade (`assets/cockpit-template.html`):** Interactive Workspace Topology SVG in Impact tab, real-time `/` finding search, `j`/`k`/`c`/`q`/`d`/`f`/`?` keyboard navigation, Warm Paper Light ↔ Slate Dark theme toggle (`t` hotkey + `localStorage`), Round 2+ Delta badges & Resolved drawer, and one-click Copy Markdown summary.
- **Expanded Core Golden Eval Suite:** Grew `evals/core-cases/` from 3 → **8 strict cases** (`100% F1`, `FP=0, FN=0`) alongside 8 Mint parity cases (`16/16` total).

### Fixed
- Fixed v3.1 `platform_checks` schema mismatch (`plane` field + `CHECK_DOWNSTREAM` badge styling in Cockpit) and generalized `data_risk_score` beyond Mint rule IDs in `core/probe_runner.py`.
- Added `repo/` to default `L4` persistence layer patterns so Go `internal/repo/` directories automatically activate SQL pagination & LIKE-escape checks.
- Cleaned remaining legacy Mint docstrings & Cockpit labels (`REVIEW.md §8`, `Lesson L4`) while preserving 100% `mint-*.v1` schema alias compatibility.

## [3.1.0] - 2026-12-16

### Added
- **AI-Assisted Onboarding Skill (`skills/rk-onboard/SKILL.md`):** 12th multi-harness skill guiding Claude Code, Antigravity, or Codex to scan a repo or multi-repo workspace, map cross-repo calls/dependencies with file evidence, extract project conventions into `proposed_rules[]`, and apply a verified `profile.json`.
- **Zero-Token Workspace Onboard Pack (`core/onboard_scanner.py` + `rk init --scan-pack`):** Breadth-first read-only scanner emitting `review-kit.onboard-pack.v1` with depth-2 folder trees, direct manifest excerpts (`go.mod`, `package.json`, `pyproject.toml`, `buf.yaml`, `codegen.*`, `Makefile`, Helm/Terraform/workflows), SSOT/linter inventories, and deterministic cross-repo `candidate_edges[]`.
- **4-Gate Profile Draft Firewall (`rk profile verify-draft` & `rk profile apply-draft`):** Validates schema & regexes, verifies every repo/SSOT/evidence path exists on disk (blocks hallucinated paths), runs Kahn's topological sort on `topology.edges[]`, executes a bounded codebase dry-run on proposed rules (reporting `CLEAN` / `REVIEW` / `NOISY_WARNING` hit counts & samples), and supports non-destructive `--refresh` merges preserving user-curated `brand`, `trackers`, `custom_probes`, and existing rules.
- **Live `topology.edges[]` Wiring Across Engine:**
  - `core/probe_runner.py` uses `topology.edges[]` to target downstream consumers in cross-repo caller greps and emits downstream deploy/infra `platform_checks[]` when `trigger_layers` are touched.
  - `core/pr_triage.py` uses `topology.edges[]` for topological `stack_order` and ticket-linked cross-repo `topology_dep` DAG edges.
  - `core/context_pack.py` & `skills/rk-impact/SKILL.md` include a compact PR-filtered `workspace_topology` slice in `llm-pack.json`.
- **Installer Manifest Auto-Refresh (`install.py`):** Automatically detects and updates outdated Antigravity `plugin.json` manifests on `link --apply`.

## [3.0.0] - 2026-12-16

### Added
- **Standalone Project-Agnostic Core Engine:** Extracted into a dedicated repository with zero coupling to any single organization, workspace layout, or issue tracker.
- **Unified CLI (`rk`) & PEP 621 Packaging (`pyproject.toml`):** Single entry point (`rk slice | investigate | spec | probe | quality | pack | verify | render | action | triage | eval | clean | init | profile | doctor`).
- **5-Level Profile Auto-Resolution (`core/profile_loader.py`):** Supports `--profile`, `$REVIEW_KIT_PROFILE`, in-repo `<git-root>/.review-kit/profile.json`, automatic `owner/repo` matching across `~/.config/review-kit/profiles/`, and a **Zero-Config Default Profile** for any GitHub repository.
- **Pluggable Stack Packs (`packs/stacks/`):** Separated deterministic probes into 7 reusable packs (`universal`, `sql`, `go`, `ts_react`, `proto_grpc`, `graphql`, plus new **`python`** pack) and extended cross-language AI-slop / TODO comment checks across `//`, `/*`, `#`, and `--`.
- **Declarative JSON Rules & Python `probes.py` Hooks:** Projects can declare zero-code regex rules in `profile.json` or attach structural plugins without modifying core code.
- **Native GitHub Issues Tracker (`packs/trackers/github_issues.py`):** Extracts `#123` / `Fixes #123` / issue URLs and hydrates titles, bodies, and comments into Spec Contracts & Ticket Briefs without requiring Jira or Confluence.
- **Project Onboarding Wizard (`rk init`):** Scans local single-repo or multi-repo workspaces read-only to generate a valid `profile.json` in under 30 seconds.
- **Multi-Harness Installer (`install.py`):** Installs `rk` CLI (`~/.local/bin/rk`), 11 neutral `rk-*` skills for Claude Code (`~/.claude/skills/`), Antigravity Plugin (`~/.gemini/config/plugins/review-kit/`), and project `.agents/skills/` for Codex.
- **Brand-Agnostic Interactive HTML Boards:** Cockpit & Triage templates dynamically render `project_brand`, `stack_order` DAG columns, and conditional legends.
- **Reference Mint Profile (`profiles/mint/`):** Preserves 100% parity (8/8 strict golden evals) alongside new Core Zero-Config golden evals (3/3 strict).

## [2.3.0] - 2026-12-16

### Added
- Zero-token **`llm-pack`** compiler (`core/context_pack.py`), cutting LLM diff context by **91.3%–96.5%** via risk-prioritized `L0–L6` budgets, `L7` test function/AC indexing, and language-gated SSOT doc routing.
- Lazy diff DOM rendering in Review Cockpit (`-94%` initial DOM nodes, `-30%` HTML size).
- Safe dry-run-by-default run cleanup utility (`rk clean`).

### Fixed
- Concurrent GitHub API and multi-hop Confluence discovery via `ThreadPoolExecutor`.
- GitHub REST API HTTP 422 guard routing out-of-diff comments cleanly into Pending Draft top-level body.
- Idempotent Tricorder rule health metrics & dismissal logging.
- Path traversal and binary magic-byte (`PNG`/`JPEG`/`WEBP`) verification for inlined Figma screenshots, plus XSS URL/data-URI guards in HTML templates.
- Spec table column-role matching, Go brace counting inside strings/comments, and `PENDING_AUDIT` scorecard state.

## [2.2.0] - 2026-12-16

### Added
- Zero-context **Peer-PR Onboarding** (`rk-brief`): 4-hop autonomous context discovery (Jira + Epic + Confluence + Rovo + Google Drive + multi-transport Figma MCP/REST/local), Biz/Tech Ticket Onboarding Brief, Author Intent vs. Diff check, Reviewer Questions, and Pending Draft `question` actions.

## [2.0.0] - 2026-12-16

### Added
- Multi-stage **Code Quality + Spec-Grounded Business Accuracy** architecture: Bidirectional Requirements Traceability Matrix (RTM), Business Truth Table, Field-to-DB Mapping, clean-context Adversarial Verifier-Judge Firewall (`rk-judge`), Dual Scorecards, Golden Eval harness, and Rule Health telemetry.

## [1.0.0] - 2026-12-16

### Added
- Initial PR Stack Triage Radar, L0–L8 Diff Slicer, Guided Reading Tour, Deterministic Probes, Interactive Review Cockpit HTML, and safe Pending Draft review pipeline.
