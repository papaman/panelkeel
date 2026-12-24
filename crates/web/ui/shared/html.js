// HTML of a customer's page as something to edit, and back to text.
//
// The page may be hostile, because others can have written to the website. So nothing of it becomes markup here: the
// elements are made one by one from a list, without the page's attributes. What an element said in the file is kept
// as text beside it, and written back as it was. What cannot be shown stays as a closed box with its own text.
import { el, t } from "../kit/dom.js";

const words = (text) => new Set(text.split(" "));
const VOID = words("area base br col embed hr img input link meta param source track wbr");
/** Their content is no markup, up to the end tag. */
const RAW = words("iframe noembed noframes noscript script style textarea title xmp");
/** Shown closed, with everything inside. */
const CLOSED = words("audio canvas map math object picture select svg template video");
const SHOWN = words("a b big blockquote br caption cite code col colgroup dd del dfn dl dt em font h1 h2 h3 h4 h5 h6 hr i ins kbd li mark ol p pre q s samp small span strike strong sub sup table tbody td tfoot th thead tr tt u ul var");
const INLINE = words("abbr bdi bdo button data label output rp rt ruby time");
/** These end a paragraph that is still open. */
const BLOCKS = words("address article aside blockquote center dd details div dl dt fieldset figure footer form h1 h2 h3 h4 h5 h6 header hr li main nav ol p pre section table ul");
/** What ends by itself when one of these begins, and where the search stops. */
const ENDS = {
  li: [words("li"), words("ul ol")],
  dt: [words("dt dd"), words("dl")],
  dd: [words("dt dd"), words("dl")],
  td: [words("td th"), words("tr table")],
  th: [words("td th"), words("tr table")],
  tr: [words("tr"), words("table")],
  tbody: [words("tbody thead tfoot caption colgroup"), words("table")],
  thead: [words("tbody thead tfoot caption colgroup"), words("table")],
  tfoot: [words("tbody thead tfoot caption colgroup"), words("table")],
};
/** Only looks that stay inside the page. None can load anything. */
const LOOKS = ["background-color", "color", "font-family", "font-size", "font-style", "font-weight", "line-height", "text-align", "text-decoration-line", "vertical-align"];

const LATIN = "nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml".split(" ");
const ENTITIES = new Map([
  ...LATIN.map((name, i) => [name, String.fromCharCode(160 + i)]),
  ...Object.entries({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", euro: "€", ndash: "–", mdash: "—", lsquo: "‘", rsquo: "’", sbquo: "‚", ldquo: "“", rdquo: "”", bdquo: "„", bull: "•", hellip: "…", trade: "™", larr: "←", rarr: "→", uarr: "↑", darr: "↓", ensp: "\u2002", emsp: "\u2003", thinsp: "\u2009", minus: "−", infin: "∞", ne: "≠", le: "≤", ge: "≥", lsaquo: "‹", rsaquo: "›" }),
]);

/** Text without entities, or null if it has one that is not known here. */
export function decode(text) {
  let known = true;
  const out = text.replace(/&(?:#(\d{1,7})|#[xX]([\da-fA-F]{1,6})|([a-zA-Z][a-zA-Z\d]*));/g, (all, ten, sixteen, name) => {
    if (name) {
      known &&= ENTITIES.has(name);
      return ENTITIES.get(name) ?? all;
    }
    const n = ten ? Number(ten) : Number.parseInt(sixteen, 16);
    known &&= n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n < 0xe000);
    return known ? String.fromCodePoint(n) : all;
  });
  return known ? out : null;
}

export const encode = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\u00a0/g, "&nbsp;");
const quote = (text) => encode(text).replace(/"/g, "&quot;");

/** Where a tag that begins at `from` ends: past its `>`, or -1. Quotes and programs in it may contain one. */
function endOfTag(text, from) {
  let quoted = "";
  for (let i = from + 1; i < text.length; i++) {
    if (text.startsWith("<?", i)) {
      i = text.indexOf("?>", i) + 1;
      if (i === 0) return -1;
    } else if (quoted) {
      if (text[i] === quoted) quoted = "";
    } else if (text[i] === ">") {
      return i + 1;
    } else if ((text[i] === '"' || text[i] === "'") && /[=\s]/.test(text[i - 1])) {
      quoted = text[i];
    }
  }
  return -1;
}

/** Cuts a text into { kind, raw, name }: text, open, close, or other for comments, programs and the like. */
function* tokens(text) {
  let at = 0;
  const upTo = (mark, from, also = mark.length) => {
    const found = text.indexOf(mark, from);
    return found < 0 ? text.length : found + also;
  };
  while (at < text.length) {
    if (text[at] !== "<") {
      const end = upTo("<", at, 0);
      yield { kind: "text", raw: text.slice(at, end) };
      at = end;
      continue;
    }
    const next = /^<(\/?)([a-zA-Z][^\s/>]*)/.exec(text.slice(at, at + 200));
    let kind = "other";
    let end;
    if (text.startsWith("<!--", at)) end = upTo("-->", at + 4);
    else if (text.startsWith("<?", at)) end = upTo("?>", at);
    else if (text.startsWith("<!", at)) end = upTo(">", at);
    else if (next) {
      kind = next[1] ? "close" : "open";
      end = endOfTag(text, at);
      if (end < 0) [kind, end] = ["other", text.length];
    } else {
      yield { kind: "text", raw: "<" };
      at += 1;
      continue;
    }
    const name = kind === "other" ? "" : next[2].toLowerCase();
    if (kind === "open" && RAW.has(name) && !text.slice(at, end).endsWith("/>")) {
      const rest = new RegExp(`</${name}(?=[\\s/>])`, "gi");
      rest.lastIndex = end;
      const last = rest.exec(text);
      kind = "other";
      end = last ? upTo(">", last.index) : text.length;
      yield { kind, raw: text.slice(at, end), name };
    } else {
      yield { kind, raw: text.slice(at, end), name };
    }
    at = end;
  }
}

/** The attributes of a start tag as pairs of a name and a value, in their order. Null for a value that is not there. */
export function attributes(open) {
  const inside = open.replace(/^<[^\s/>]+/, "").replace(/\/?>$/, "");
  const out = [];
  const one = /([^\s=/"'>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  for (let m = one.exec(inside); m; m = one.exec(inside)) out.push([m[1], m[2] ?? m[3] ?? m[4] ?? null]);
  return out;
}

/** A start tag with other values. A null takes the attribute away. What had a program in it stays as it is. */
export function change(open, name, changes) {
  if (open.includes("<?")) return open;
  const left = new Map(Object.entries(changes));
  const all = [];
  for (const [key, value] of attributes(open)) {
    const low = key.toLowerCase();
    if (!left.has(low)) all.push(value === null ? key : `${key}="${value.replace(/"/g, "&quot;")}"`);
    else if (left.get(low) !== null) all.push(`${key}="${quote(left.get(low))}"`);
    left.delete(low);
  }
  for (const [key, value] of left) if (value !== null) all.push(`${key}="${quote(value)}"`);
  return `<${[name, ...all].join(" ")}>`;
}

export const valueOf = (open, name) => {
  const found = attributes(open).find(([key]) => key.toLowerCase() === name);
  return found ? (decode(found[1] ?? "") ?? found[1]) : "";
};

const looksOf = (style) => LOOKS.map((p) => [p, style.getPropertyValue(p)]).filter(([, v]) => v);
/** The looks that differ from none, as one text to compare. */
const lookText = (node) => looksOf(node.style).map(([p, v]) => `${p}: ${v}`).join("; ");

/** A closed box for what cannot be shown. */
export function kept(raw, name) {
  const about = { img: () => [t("customer.html-editor.picture"), valueOf(raw, "alt") || valueOf(raw, "src")] }[name]?.() ??
    [name || (raw.startsWith("<!--") ? t("customer.html-editor.comment") : t("customer.html-editor.code")), ""];
  return el("span", { class: "kept", contenteditable: "false", "data-raw": raw, title: raw.slice(0, 300) }, about.filter(Boolean).join(": ").slice(0, 100));
}

const originals = new WeakMap();

function textNode(raw) {
  const shown = decode(raw);
  if (shown === null) {
    // The parts that are known stay text.
    const parts = [""];
    for (const part of raw.split(/(&#?[a-zA-Z\d]+;)/)) {
      if (decode(part) === null) parts.push(kept(part, part), "");
      else parts.push(parts.pop() + part);
    }
    return parts.flatMap((part) => (typeof part === "string" ? (part ? textNode(part) : []) : [part]));
  }
  const node = document.createTextNode(shown);
  originals.set(node, [shown, raw]);
  return [node];
}

function element({ raw, name }) {
  const made = document.createElement(SHOWN.has(name) ? name : INLINE.has(name) ? "span" : "div");
  made.dataset.open = raw;
  if (made.localName !== name) made.dataset.name = name;
  if (name === "a") made.setAttribute("href", "#");
  for (const [key, value] of attributes(raw)) {
    const low = key.toLowerCase();
    if (["colspan", "rowspan"].includes(low) && /^\d{1,3}$/.test(value)) made.setAttribute(low, value);
    if (low === "align" && /^(left|right|center|justify)$/i.test(value) && name !== "table") made.style.setProperty("text-align", value);
    if (low !== "style") continue;
    // A sheet of its own reads the text. It belongs to nothing on the screen.
    const read = document.implementation.createHTMLDocument("").createElement("p").style;
    read.cssText = decode(value ?? "") ?? "";
    for (const [p, v] of looksOf(read)) if (!/^(transparent|initial)$/.test(v) && !/\(/.test(v.replace(/\b(rgba?|hsla?)\(/g, ""))) made.style.setProperty(p, v);
  }
  made.dataset.look = lookText(made);
  return made;
}

/** The part of a page that people see, and what is around it: [before, body, after]. */
export function split(source) {
  let from = 0;
  let to = source.length;
  let at = 0;
  let inBody = false;
  for (const token of tokens(source)) {
    at += token.raw.length;
    if (token.kind === "open" && token.name === "body" && !inBody) [from, inBody] = [at, true];
    if (token.kind === "close" && token.name === "head" && !inBody) from = at;
    if (token.kind === "close" && (token.name === "body" || token.name === "html") && to === source.length) to = at - token.raw.length;
  }
  return [source.slice(0, from), source.slice(from, to), source.slice(to)];
}

/** The elements to edit. */
export function read(source) {
  const root = document.createDocumentFragment();
  const stack = [{ name: "", node: root }];
  const top = () => stack.at(-1);
  const nameAt = (i) => stack[i].name;
  /** Ends elements down to this place of the stack. In the file they have no end tag of their own. */
  const cut = (i) => {
    for (const { node } of stack.splice(i)) node.dataset.close = "";
  };
  let closed = null;
  for (const token of tokens(source)) {
    const { kind, raw, name } = token;
    if (closed) {
      closed.raw += raw;
      if (name === closed.name && kind === "open" && !raw.endsWith("/>")) closed.depth += 1;
      if (name === closed.name && kind === "close") closed.depth -= 1;
      if (closed.depth === 0) {
        top().node.append(kept(closed.raw, closed.name));
        closed = null;
      }
    } else if (kind === "text") {
      top().node.append(...textNode(raw));
    } else if (kind === "other") {
      top().node.append(kept(raw, name));
    } else if (kind === "close") {
      const found = stack.findLastIndex((s) => s.name === name);
      if (found <= 0) {
        top().node.append(kept(raw, raw));
        continue;
      }
      cut(found + 1);
      const { node } = stack.pop();
      if (raw !== `</${name}>`) node.dataset.close = raw;
    } else if (CLOSED.has(name) && !raw.endsWith("/>")) {
      closed = { name, raw, depth: 1 };
    } else {
      if (BLOCKS.has(name)) {
        const p = stack.findLastIndex((s) => s.name === "p" || s.name === "td" || s.name === "table");
        if (p > 0 && nameAt(p) === "p") cut(p);
      }
      if (ENDS[name]) {
        const [ended, until] = ENDS[name];
        for (let i = stack.length - 1, last = -1; i > 0; i--) {
          if (ended.has(nameAt(i))) last = i;
          if (until.has(nameAt(i)) || i === 1) {
            if (last > 0) cut(last);
            break;
          }
        }
      }
      if (VOID.has(name) && !["br", "hr", "col"].includes(name) || CLOSED.has(name)) {
        top().node.append(kept(raw, name));
        continue;
      }
      const node = element(token);
      top().node.append(node);
      if (!VOID.has(name)) stack.push({ name, node });
      // No real page is this deep, and one that is would stop the browser.
      if (stack.length > 500) throw new Error("too deep");
    }
  }
  if (closed) top().node.append(kept(closed.raw, closed.name));
  cut(1);
  return root;
}

/** The style of an element in the file with the looks that it has now. */
function restyle(node, open) {
  const before = valueOf(open, "style").split(/;(?![^(]*\))/).map((d) => d.trim()).filter(Boolean);
  const other = before.filter((d) => !LOOKS.includes(d.split(":")[0].trim().toLowerCase()) && !/^text-decoration\s*:/i.test(d));
  return [...other, lookText(node)].filter(Boolean).join("; ") || null;
}

/** The elements as text. What nobody touched is as it was in the file. */
export function write(node) {
  if (node.nodeType === Node.TEXT_NODE) {
    const [shown, raw] = originals.get(node) ?? [];
    return shown === node.data ? raw : encode(node.data);
  }
  if (node.nodeType === Node.ELEMENT_NODE && node.dataset.raw !== undefined) return node.dataset.raw;
  const inside = [...node.childNodes].map(write).join("");
  if (node.nodeType !== Node.ELEMENT_NODE) return inside;
  const name = node.dataset.name ?? node.localName;
  let open = node.dataset.open;
  if (open === undefined) {
    const more = ["colspan", "rowspan", "color", "face", "size"].map((a) => [a, node.getAttribute(a)]).filter(([, v]) => v !== null);
    open = change(`<${name}>`, name, { ...Object.fromEntries(more), style: node.getAttribute("style") || null });
  } else if (lookText(node) !== node.dataset.look) {
    open = change(open, name, { align: null, style: restyle(node, open) });
  }
  return VOID.has(name) ? open : `${open}${inside}${node.dataset.close ?? `</${name}>`}`;
}
