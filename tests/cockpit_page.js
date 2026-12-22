// Runs the script of a rendered cockpit in a minimal page and plays user actions on it.
// Usage: node cockpit_page.js <cockpit.html> '<json list of scenarios>'. A scenario is a list of steps and gets a page of its own.
// Prints for each scenario the decisions that the page would send, and what it scrolled to last.
"use strict";
const fs = require("fs");

class Element {
  constructor(tag) {
    Object.assign(this, { tagName: tag.toUpperCase(), className: "", id: "", children: [], dataset: {}, attributes: {}, listeners: {}, value: "", hidden: false });
    this.style = { setProperty() {} };
    const names = () => this.className.split(/\s+/).filter(Boolean);
    this.classList = {
      contains: (name) => names().includes(name),
      add: (name) => { if (!names().includes(name)) this.className = [...names(), name].join(" "); },
      remove: (name) => { this.className = names().filter((n) => n !== name).join(" "); },
      toggle: (name, on) => { this.classList[on ? "add" : "remove"](name); },
    };
  }
  get textContent() { return (this.text || "") + this.children.map((c) => c.textContent).join(""); }
  set textContent(text) { this.children = []; this.text = String(text); }
  set innerHTML(html) { this.textContent = html.replace(/<[^>]*>/g, ""); }
  get childNodes() { return this.children; }
  get offsetHeight() { return 0; }
  appendChild(child) { this.children.push(child); return child; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }
  removeAttribute(name) { delete this.attributes[name]; }
  addEventListener(type, listener) { (this.listeners[type] = this.listeners[type] || []).push(listener); }
  fire(type, event = {}) { (this.listeners[type] || []).forEach((f) => f({ preventDefault() {}, target: this, currentTarget: this, ...event })); }
  scrollIntoView() { page.lastShown = this; }
  focus() {}
  blur() {}
  select() {}
  * all() { for (const child of this.children) { yield child; yield* child.all(); } }
  querySelectorAll(selector) {
    const [, tag, classes, name] = /^(\w*)((?:\.[\w-]+)*)(?:\[name="(.*)"\])?$/.exec(selector);
    const wanted = classes.split(".").filter(Boolean);
    return [...this.all()].filter((e) => (!tag || e.tagName === tag.toUpperCase()) && wanted.every((c) => e.classList.contains(c)) && (!name || e.name === name));
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

const page = { lastShown: null, sent: null };
const html = fs.readFileSync(process.argv[2], "utf8");
const markup = html.slice(html.indexOf("<body"), html.indexOf('<script id="rk-data"'));
const [, json, script] = /<script id="rk-data" type="application\/json">([\s\S]*?)<\/script>\s*<script>([\s\S]*?)<\/script>/.exec(html);

function open() {
  const document = new Element("document");
  document.documentElement = new Element("html");
  document.createElement = (tag) => new Element(tag);
  document.createElementNS = (_, tag) => new Element(tag);
  document.createTextNode = (text) => Object.assign(new Element("text"), { text: String(text) });
  document.getElementById = (id) => [...document.all()].find((e) => e.id === id) || null;
  for (const [, tag, attributes] of markup.matchAll(/<(\w+)((?:\s+[\w-]+(?:="[^"]*")?)*)\s*\/?>/g)) {
    const e = document.appendChild(new Element(tag));
    for (const [, name, value] of attributes.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) {
      if (name === "class") e.className = value;
      else if (name.startsWith("data-")) e.dataset[name.slice(5)] = value;
      else e[name] = value === undefined ? true : value;
    }
  }
  document.appendChild(Object.assign(new Element("script"), { id: "rk-data", text: json }));
  const storage = { getItem: () => null, setItem() {} };
  const window = { location: { hash: "#offline" }, addEventListener() {}, lavish: { queuePrompt: (_, prompt) => { page.sent = prompt.data; } } };
  new Function("document", "window", "localStorage", "navigator", script)(document, window, storage, {});
  return document;
}

function play(steps) {
  const document = open();
  for (const [action, what] of steps) {
    if (action === "key") document.fire("keydown", { key: what, target: { tagName: "BODY" } });
    else if (action === "type") { const box = document.getElementById("c-search-input"); box.value = what; box.fire("input"); }
    else if (action === "click") {
      const button = document.querySelectorAll("button").find((b) => b.textContent.startsWith(what));
      if (!button) throw new Error("no button " + what);
      button.fire("click");
    }
  }
  document.getElementById("c-decision-form").fire("submit");
  const shown = page.lastShown;
  return { items: page.sent.items, shown: shown && { id: shown.id, text: shown.textContent } };
}

console.log(JSON.stringify(JSON.parse(process.argv[3]).map(play)));
