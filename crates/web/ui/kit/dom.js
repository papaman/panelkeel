// Texts, elements and formats. Everything on a screen is made with `el`, which
// can only make text, never markup.
import texts from "../text.js";

const language = document.documentElement.lang;

function find(key) {
  return key.split(".").reduce((at, part) => at?.[part], texts);
}

/** A text from the catalogue. `{name}` in it stands for a value. */
export function t(key, values = {}) {
  const text = find(key);
  if (typeof text !== "string") return key;
  return text.replace(/\{(\w+)\}/g, (_, name) => values[name] ?? "");
}

const plural = new Intl.PluralRules(language);

/** A text with a number: `one`, `other` and what else the language needs. */
export function many(key, count, values = {}) {
  const form = find(`${key}.${plural.select(count)}`) ? plural.select(count) : "other";
  return t(`${key}.${form}`, { ...values, count: number(count) });
}

/** The explanation of a name, or nothing. */
export function explain(group, name) {
  const text = texts[group]?.[name];
  return typeof text === "string" ? text : "";
}

/**
 * el("a", { class: "x", href: "/y", on: { click: f } }, "text", node, [more])
 * Null, undefined and false leave an attribute or a child out.
 */
export function el(name, attributes = {}, ...children) {
  const made = document.createElement(name);
  for (const [key, value] of Object.entries(attributes)) {
    if (key === "on") {
      for (const [event, run] of Object.entries(value)) made.addEventListener(event, run);
    } else if (value === true) {
      made.setAttribute(key, "");
    } else if (value !== undefined && value !== null && value !== false) {
      if (key === "href" && !/^(\/(?!\/)|\?|#|https?:)/.test(value)) throw new Error("address");
      made.setAttribute(key, value);
    }
  }
  made.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false));
  return made;
}

/** A picture from `icons.svg`. It decorates: the text beside it says the same. */
export function icon(name) {
  // A copy of one in the frame, which has the address of the file.
  const made = document.querySelector("svg.icon").cloneNode(true);
  const use = made.querySelector("use");
  use.setAttribute("href", use.getAttribute("href").replace(/#.*/, `#${name}`));
  return made;
}

/** Text for screen readers only. */
export const hidden = (text) => el("span", { class: "hidden" }, text);

/** Names, addresses and keys, where each character counts. */
export const code = (text) => el("code", {}, text);

const rights = document.getElementById("main").dataset.may.split(" ");

/**
 * Whether the person has one of these: privileges on the server's side, features on the customer's.
 * Only to leave out what would not work: the server checks each call.
 */
export const may = (...names) => rights.includes("all") || names.some((n) => rights.includes(n));

let last = 0;
export const newId = (name) => `${name}-${++last}`;

/** `kind` is good, bad, warn or info. The word carries the meaning, not the colour. */
export const badge = (kind, text) => el("span", { class: `badge ${kind}` }, text);

export const note = (kind, ...children) => el("div", { class: `note ${kind}` }, ...children);

export function facts(pairs) {
  const rows = pairs.filter(Boolean).map(([name, value]) => el("div", {}, el("dt", {}, name), el("dd", {}, value)));
  return el("dl", { class: "facts" }, rows);
}

export function button(text, run, { kind = "", about = "" } = {}) {
  // A visible word is the same in every row, so its hidden rest says which row.
  return el("button", { type: "button", class: kind, on: { click: run } }, text, about && hidden(` ${about}`));
}

export function link(text, href, about = "") {
  return el("a", { href }, text, about && hidden(` ${about}`));
}

export const number = (n) => new Intl.NumberFormat(language).format(n);

const day = new Intl.DateTimeFormat(language, { dateStyle: "medium" });
const moment = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" });

/** A Unix time or an ISO 8601 text. */
function time(value, format) {
  const at = typeof value === "number" ? new Date(value * 1000) : new Date(value);
  if (Number.isNaN(at.getTime())) return "";
  return el("time", { datetime: at.toISOString() }, format.format(at));
}

export const dateOf = (value) => time(value, day);
export const timeOf = (value) => time(value, moment);
export const daysUntil = (unix) => Math.floor((unix * 1000 - Date.now()) / 86400000);

export function bytes(n) {
  const units = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"];
  let at = 0;
  for (; n >= 1024 && at < units.length - 1; at++) n /= 1024;
  const digits = n < 10 && at > 0 ? 1 : 0;
  const options = { style: "unit", unit: units[at], unitDisplay: "short", maximumFractionDigits: digits };
  return new Intl.NumberFormat(language, options).format(n);
}

export const megabytes = (n) => bytes(Number(n) * 1048576);

/** A limit as the API gives it: a number, or “unlimited”. */
export function limit(value, format = number) {
  return value === "unlimited" || value === null ? t("kit.unlimited") : format(Number(value));
}

/** Runs `work` for all, a few at a time, and keeps the order. */
export async function each(items, work) {
  const out = [];
  let next = 0;
  const lane = async () => {
    while (next < items.length) {
      const at = next++;
      out[at] = await work(items[at]);
    }
  };
  await Promise.all([lane(), lane(), lane(), lane()]);
  return out;
}
