// Runs the script of a rendered cockpit in a small page and plays what a person does there. Reads one JSON job from stdin:
//   {"html": text, "scenarios": [[step, ...], ...], "lavish": true, "storage": {key: text} or "blocked", "hash": "#finding/A-01"}
// Every scenario gets a page of its own. The steps:
//   ["key", key]              press a key; ["key", key, "TEXTAREA"] presses it in a field
//   ["search", text]          type into the search field; ["note", text] types into the comment
//   ["click", text]           click the first button whose text starts with `text`; ["choose", value] picks it in the panel
//   ["reload"]                open the page again with the same storage and address; ["address", hash] changes the address of the open page
//   ["walk"]                  open everything that the page has, and keep all that a person can read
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
    this.kids.forEach((kid) => { kid.parentNode = null; });
    this.kids = [];
    this.append(...nodes);
  }
  contains(node) { return !!node && (node === this || this.contains(node.parentNode)); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }
  addEventListener(type, listener) { (this.listeners[type] = this.listeners[type] || []).push(listener); }
  fire(type, event = {}) { (this.listeners[type] || []).forEach((listener) => listener({ preventDefault() {}, target: this, currentTarget: this, ...event })); }
  click() {
    if (this.disabled) return;
    if (this.tagName === "BUTTON") this.focus();
    if (this.tagName === "A" && this.download) page.downloaded = { name: this.download, json: JSON.parse(this.href.text) };
    this.fire("click");
  }
  focus() { page.focus = this; }
  scrollIntoView() {}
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
const run = new Function("document", "window", "location", "history", "localStorage", "navigator", "Blob", "URL", script);
let page;

function open() {
  const document = new Element("#document");
  document.documentElement = new Element("html");
  document.body = new Element("body");
  document.documentElement.append(document.body);
  document.append(document.documentElement);
  document.createElement = (tag) => new Element(tag);
  document.getElementById = (id) => (id === "rk-data" ? new Element("script", json) : [...document.all()].find((e) => e.id === id) || null);
  Object.defineProperty(document, "activeElement", { get: () => (document.contains(page.focus) ? page.focus : document.body) });
  Object.assign(page, { document, focus: null });
  const window = page.window = new Element("window");
  if (job.lavish) window.lavish = { queuePrompt: (_, prompt) => { page.payload = prompt.data; } };
  const blocked = () => { throw new Error("storage is blocked"); };
  const storage = job.storage === "blocked"
    ? { getItem: blocked, setItem: blocked }
    : { getItem: (key) => (key in page.saved ? page.saved[key] : null), setItem: (key, text) => { page.saved[key] = String(text); } };
  const history = { replaceState: (_, __, address) => { page.location.hash = address; } };
  const clipboard = { writeText: (text) => { page.copied = text; return Promise.resolve(); } };
  const Blob = class { constructor(parts) { this.text = parts.join(""); } };
  run(document, window, page.location, history, storage, { clipboard }, Blob, { createObjectURL: (blob) => blob, revokeObjectURL() {} });
}

const flat = (text) => text.replace(/\s+/g, " ").trim();
const read = (e) => flat([e.textContent, ...[e, ...e.all()].flatMap((x) => [x.title, x.value, x.placeholder])].join(" "));
const button = (text) => {
  const found = page.document.querySelectorAll("button").find((b) => b.textContent.startsWith(text));
  if (!found) throw new Error("no button " + text);
  return found;
};
const press = (key, field) => page.document.fire("keydown", { key, target: { tagName: field || "BODY" } });
const type = (field, text) => { field.focus(); field.value = text; field.fire("input"); };

const STEPS = {
  key: press,
  click: (text) => button(text).click(),
  search: (text) => type(page.document.querySelector(".search"), text),
  note: (text) => type(page.document.querySelector("textarea"), text),
  choose(value) {
    const field = page.document.querySelector("select");
    field.value = value;
    field.fire("change");
  },
  reload: open,
  address(hash) {
    page.location.hash = hash;
    page.window.fire("hashchange");
  },
  walk() {
    const pages = [], keep = () => pages.push(read(page.document.body));
    press("o"); keep();
    for (const list of "123") {
      press(list); keep();
      const rows = () => page.document.querySelector(".rows").querySelectorAll("button");
      for (let i = 0; i < rows().length; i++) { rows()[i].click(); keep(); }
    }
    page.walked = pages.join("\n");
  },
};

// Headings and closed sections that promise something and have nothing in them
function empty() {
  const all = [...page.document.all()], last = (e) => e.parentNode.kids[e.parentNode.kids.length - 1] === e;
  return all.filter((e) => (e.tagName === "DETAILS" && e.kids.slice(1).every((kid) => !flat(kid.textContent) && !kid.querySelector("img"))) || (e.tagName === "H3" && last(e))).map((e) => flat(e.textContent));
}

function play(steps) {
  page = { saved: job.storage === "blocked" ? {} : { ...job.storage }, location: { hash: job.hash }, payload: null, downloaded: null, copied: null, walked: "" };
  open();
  const hollow = new Set(empty());
  for (const [action, ...args] of steps) { STEPS[action](...args); empty().forEach((title) => hollow.add(title)); }

  const { document } = page, focused = document.activeElement, text = (selector) => { const e = document.querySelector(selector); return e ? read(e) : ""; };
  const cells = (row) => row.kids.filter((cell) => !cell.className.split(" ").includes("ln__dot")).map((cell) => cell.textContent);
  const result = {
    header: text(".top"), list: text(".list"), code: text(".stage"), note: text(".note"), home: text(".home"),
    rows: document.querySelectorAll(".row__title").filter((e) => document.querySelector(".rows").contains(e)).map((e) => e.textContent),
    lines: document.querySelectorAll(".ln").filter((row) => row.kids.length > 1).map(cells),
    hit: document.querySelectorAll(".ln--hit").map((row) => cells(row).pop()).join("\n"),
    tags: [...new Set([...document.all()].map((e) => e.tagName))], links: document.querySelectorAll("a").map((e) => e.href),
    empty: [...hollow], focus: focused.tagName + (["H2", "BUTTON"].includes(focused.tagName) ? ` ${flat(focused.textContent)}` : ""), saved: page.saved, hash: page.location.hash, copied: page.copied, walked: page.walked,
  };
  const keyed = (key) => document.querySelectorAll("[data-k]").find((e) => e.attributes["data-k"] === key);
  if (!document.querySelector(".send").open) keyed("send").click();
  result.panel = text(".send");
  keyed("send-now").click();
  return { ...result, payload: page.payload, items: page.payload ? page.payload.items : [], downloaded: page.downloaded };
}

process.stdout.write(JSON.stringify(job.scenarios.map(play)));
