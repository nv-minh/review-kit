// Runs the script of a rendered cockpit in a small page and plays what a person does there. Reads one JSON job from stdin:
//   {"html": text, "scenarios": [[step, ...], ...], "lavish": true, "clipboard": true, "storage": {key: text} or "blocked", "hash": "#finding/A-01"}
// Every scenario gets a page of its own. The steps:
//   ["key", key]              press a key; ["key", key, "TEXTAREA"] presses it in a field; a fourth value adds to the event: {"metaKey": true}
//   ["hold", key, times]      hold a key down: the browser repeats it, also in a field that the first press has opened
//   ["search", text]          type into the search field; ["note", text] types into the comment
//   ["click", text]           click the first button whose text starts with `text`; ["choose", value] picks it in the panel
//   ["open", text]            open the closed section whose title starts with `text`; ["scroll", top] scrolls the overview,
//                             and ["window", top] the window, as on a narrow page
//   ["reload"]                open the page again with the same storage and address; ["address", hash] changes the address of the open page
//   ["tab", number]           go on in another tab of the same browser; after ["asleep"] a tab does not hear what another one saves
//   ["full"]                  the storage takes nothing more; ["wait", seconds]
//   ["walk"]                  open everything that the page has, and keep all that a person can read
//   ["follow"]                click each link in the rows of the overview, and keep its text and the line or the title that it opens
// Prints for each scenario what the page shows after the steps, and what it sends when the person presses the button for that.
"use strict";
const fs = require("fs");

class Element {
  constructor(tag, text = "") {
    Object.assign(this, { tagName: tag.toUpperCase(), text, kids: [], parentNode: null, attributes: {}, listeners: {}, className: "", id: "" });
    Object.assign(this, { value: "", title: "", href: "", target: "", rel: "", src: "", alt: "", type: "", placeholder: "", download: "", htmlFor: "", tabIndex: -1 });
    Object.assign(this, { disabled: false, open: false, hidden: false, scrollTop: 0, offsetTop: 0, clientHeight: 0 });
    this.style = { setProperty() {} };
  }
  get textContent() { return this.text + this.kids.map((kid) => kid.textContent).join(""); }
  set textContent(text) { this.replaceChildren(text); }
  set innerHTML(html) { throw new Error("the page must not write HTML"); }
  append(...nodes) {
    for (const node of nodes) {
      if (!(node instanceof Element) && !["string", "number"].includes(typeof node)) throw new Error(`the page would show "${node}"`);
      const kid = node instanceof Element ? node : new Element("#text", String(node));
      if (kid.parentNode) kid.parentNode.kids.splice(kid.parentNode.kids.indexOf(kid), 1);
      kid.parentNode = this;
      this.kids.push(kid);
    }
  }
  replaceChildren(...nodes) {
    this.kids.forEach((kid) => Object.assign(kid, { parentNode: null, scrollTop: 0 }));  // a browser forgets how far it was scrolled
    this.kids = [];
    this.append(...nodes);
  }
  contains(node) { return !!node && (node === this || this.contains(node.parentNode)); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }
  addEventListener(type, listener) { (this.listeners[type] = this.listeners[type] || []).push(listener); }
  // False when a listener has stopped what the browser does next
  fire(type, more = {}) {
    let goesOn = true;
    const event = { preventDefault() { goesOn = false; }, target: this, currentTarget: this, ...more };
    (this.listeners[type] || []).forEach((listener) => listener(event));
    return goesOn;
  }
  click() {
    if (this.disabled) return;
    if (this.tagName === "BUTTON") this.focus();
    if (this.tagName === "A" && this.download) page.downloads.push({ name: this.download, json: JSON.parse(this.href.text) });
    this.fire("click");
  }
  root() { return this.parentNode ? this.parentNode.root() : this; }
  focus() { this.root().focused = this; }
  blur() { this.root().focused = null; }
  remove() { this.parentNode.kids.splice(this.parentNode.kids.indexOf(this), 1); this.parentNode = null; }
  // Behind an open dialog nothing can be selected
  select() { const dialog = this.root().querySelector("dialog"); if (!dialog.open || dialog.contains(this)) { this.focus(); this.root().selected = this.value; } }
  scrollIntoView() { page.scrolled = flat(this.textContent); }
  getBoundingClientRect() { return { top: 0, bottom: 0, height: 0 }; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  * all() { for (const kid of this.kids) { yield kid; yield* kid.all(); } }
  // `tag`, `.class` and `[attribute]`, and lists of them
  querySelectorAll(selector) {
    const fits = (e, one) => (one[0] === "." ? e.className.split(/\s+/).includes(one.slice(1)) : one[0] === "[" ? one.slice(1, -1) in e.attributes : e.tagName === one.toUpperCase());
    return [...this.all()].filter((e) => selector.split(",").some((one) => fits(e, one.trim())));
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

const job = JSON.parse(fs.readFileSync(0, "utf8"));
const [, json, script] = /<script id="rk-data" type="application\/json">([\s\S]*?)<\/script>\s*<script>([\s\S]*?)<\/script>/.exec(job.html);
const run = new Function("document", "window", "location", "history", "localStorage", "navigator", "Blob", "URL", "Date", script);
const Clock = class extends Date { constructor(...at) { super(...(at.length ? at : [page.now])); } };
let page;  // the tab that is in front (`document`, `window`, `location`), and what all tabs share

const show = (at) => Object.assign(page, { at, ...page.tabs[at] });
function open(at = page.at) {
  const document = new Element("#document");
  document.documentElement = new Element("html");
  document.body = new Element("body");
  document.documentElement.append(document.body);
  document.append(document.documentElement);
  document.createElement = (tag) => new Element(tag);
  document.getElementById = (id) => (id === "rk-data" ? new Element("script", json) : [...document.all()].find((e) => e.id === id) || null);
  document.execCommand = () => { page.copied = document.selected; return true; };
  Object.defineProperty(document, "activeElement", { get: () => (document.contains(document.focused) ? document.focused : document.body) });
  const window = Object.assign(new Element("window"), { scrollY: 0, scrollTo: (_, top) => { window.scrollY = top; } }), location = page.tabs[at] ? page.tabs[at].location : { hash: job.hash };
  page.tabs[at] = { document, window, location };
  show(at);
  if (job.lavish) window.lavish = { queuePrompt: (_, prompt) => { page.payload = prompt.data; } };
  const deny = (isDenied) => { if (isDenied) throw new Error("the browser does not allow it"); };
  const storage = {
    getItem(key) { deny(job.storage === "blocked"); return key in page.saved ? page.saved[key] : null; },
    setItem(key, text) {
      deny(job.storage === "blocked" || page.full);
      page.saved[key] = String(text);
      if (!page.asleep) page.tabs.forEach((tab) => { if (tab.window !== window) tab.window.fire("storage", { key }); });
    },
  };
  const history = { replaceState: (_, __, address) => { location.hash = address; } };
  const clipboard = { writeText: async (text) => { deny(job.clipboard === false); page.copied = text; } };
  const Blob = class { constructor(parts) { this.text = parts.join(""); } };
  run(document, window, location, history, storage, { clipboard }, Blob, { createObjectURL: (blob) => blob, revokeObjectURL() {} }, Clock);
}

const flat = (text) => text.replace(/\s+/g, " ").trim();
const read = (e) => flat([e.textContent, ...[e, ...e.all()].flatMap((x) => [x.title, x.value, x.placeholder])].join(" "));
const button = (text) => {
  const found = page.document.querySelectorAll("button").find((b) => b.textContent.startsWith(text));
  if (!found) throw new Error("no button " + text);
  return found;
};
const type = (field, text) => { page.typed = field; field.focus(); field.value = text; field.fire("input"); };
function press(target, key, more) {
  const goesOn = page.document.fire("keydown", { key, target, ...more });
  if (goesOn && key.length === 1 && ["INPUT", "TEXTAREA"].includes(target.tagName)) type(target, target.value + key);
}

const cells = (row) => row.kids.filter((cell) => !cell.className.split(" ").includes("ln__dot")).map((cell) => cell.textContent);

const STEPS = {
  key: (key, field, more) => press(field ? page.document.querySelector(field) : page.document.body, key, more),
  hold(key, times) { for (let i = 0; i < times; i++) press(i ? page.document.activeElement : page.document.body, key, { repeat: i > 0 }); },
  click: (text) => button(text).click(),
  search: (text) => type(page.document.querySelector(".search"), text),
  note: (text) => type(page.document.querySelector("textarea"), text),
  choose(value) {
    const field = page.document.querySelector("select");
    field.value = value;
    field.fire("change");
  },
  open(text) { page.document.querySelectorAll("details").find((e) => flat(e.textContent).startsWith(text)).open = true; },
  scroll(top) { page.document.querySelector(".home").scrollTop = top; },
  window(top) { page.window.scrollY = top; },
  reload: () => open(),
  tab: (at) => (page.tabs[at] ? show(at) : open(at)),
  asleep() { page.asleep = true; },
  full() { page.full = true; },
  wait(seconds) { page.now += seconds * 1000; },
  address(hash) {
    page.location.hash = hash;
    page.window.fire("hashchange");
  },
  walk() {
    const pages = [], keep = () => pages.push(read(page.document.body));
    STEPS.key("o"); keep();
    for (const list of "123") {
      STEPS.key(list); keep();
      const rows = () => page.document.querySelector(".rows").querySelectorAll("button");
      for (let i = 0; i < rows().length; i++) { rows()[i].click(); keep(); }
    }
    page.walked = pages.join("\n");
  },
  follow() {
    page.followed = page.document.querySelectorAll(".claim").map((row) => row.querySelectorAll("button").map((link) => {
      link.click();
      const line = page.document.querySelector(".ln--hit"), opened = [link.textContent, line ? cells(line).pop() : flat(page.document.querySelector("h2").textContent)];
      STEPS.key("o");
      return opened;
    }));
  },
};

// Headings, closed sections and questions that promise something and have nothing in them
function empty() {
  const all = [...page.document.all()], last = (e) => e.parentNode.kids[e.parentNode.kids.length - 1] === e;
  const isEmpty = (e) => (e.tagName === "DETAILS" && e.kids.slice(1).every((kid) => !flat(kid.textContent) && !kid.querySelector("img"))) || (e.tagName === "H3" && last(e)) || (e.className === "ask" && !flat(e.textContent));
  return all.filter(isEmpty).map((e) => flat(e.textContent) || e.className);
}

async function play(steps) {
  page = { saved: job.storage === "blocked" ? {} : { ...job.storage }, tabs: [], at: 0, now: Date.UTC(2026, 11, 22, 7), payload: null, downloads: [], copied: null, scrolled: "", walked: "" };
  open();
  const hollow = new Set(empty());
  for (const [action, ...args] of steps) {
    STEPS[action](...args);
    await new Promise((goOn) => setImmediate(goOn));  // what the page does after a promise
    empty().forEach((title) => hollow.add(title));
  }

  const { document } = page, focused = document.activeElement, text = (selector) => { const e = document.querySelector(selector); return e ? read(e) : ""; };
  const result = {
    header: text(".top"), list: text(".list"), code: text(".stage"), note: text(".note"), home: text(".home"),
    rows: document.querySelectorAll(".row__title").filter((e) => document.querySelector(".rows").contains(e)).map((e) => e.textContent),
    lines: document.querySelectorAll(".ln").filter((row) => row.kids.length > 1).map(cells),
    hit: document.querySelectorAll(".ln--hit").map((row) => cells(row).pop()).join("\n"),
    tags: [...new Set([...document.all()].map((e) => e.tagName))], links: document.querySelectorAll("a").map((e) => e.href),
    open: document.querySelectorAll("details").filter((e) => e.open).map((e) => flat(e.kids[0].textContent)), top: (document.querySelector(".home") || {}).scrollTop, window: page.window.scrollY,
    empty: [...hollow], focus: focused.tagName + (["H2", "BUTTON"].includes(focused.tagName) ? ` ${flat(focused.textContent)}` : ""), saved: page.saved, hash: page.location.hash, copied: page.copied, walked: page.walked, followed: page.followed, scrolled: page.scrolled,
    typing: document.contains(page.typed),  // the field is still the one that the person types into
  };
  const keyed = (key) => document.querySelectorAll("[data-k]").find((e) => e.attributes["data-k"] === key);
  if (!document.querySelector(".send").open) keyed("send").click();
  result.panel = text(".send");
  keyed("send-now").click();
  return { ...result, sent: text(".send"), payload: page.payload, items: page.payload ? page.payload.items : [], downloads: page.downloads };
}

(async () => {
  const results = [];
  for (const steps of job.scenarios) results.push(await play(steps));  // one after the other: they share `page`
  process.stdout.write(JSON.stringify(results));
})();
