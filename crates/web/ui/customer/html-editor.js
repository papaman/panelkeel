import { button, code, el, link, many, note, t } from "../kit/dom.js";
import { screenAt, upload } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { problem } from "../kit/form.js";
import { area, query, say, show } from "../kit/screen.js";
import { openText } from "../shared/file-text.js";
import { change, encode, kept, read, split, valueOf, write } from "../shared/html.js";

const dir = query("dir");
const file = query("file");
const path = dir ? `${dir}/${file}` : file;
const STEPS = 100;
const BLOCK = "p, h1, h2, h3, h4, h5, h6, pre, li, td, th, dt, dd, blockquote, div";

const KINDS = [["p", "customer.html-editor.paragraph"], ["h1", "customer.html-editor.heading1"], ["h2", "customer.html-editor.heading2"], ["h3", "customer.html-editor.heading3"], ["h4", "customer.html-editor.heading4"], ["pre", "customer.html-editor.preformatted"], ["blockquote", "customer.html-editor.quotation"]];
const FONTS = ["Arial, sans-serif", "Georgia, serif", "Times New Roman, serif", "Verdana, sans-serif", "Courier New, monospace"];
const SIZES = ["12px", "14px", "16px", "18px", "24px", "32px", "48px"];
const HEIGHTS = ["1", "1.25", "1.5", "1.75", "2"];
const quoted = (text) => encode(text).replace(/"/g, "&quot;");

let unsaved = false;
addEventListener("beforeunload", (event) => unsaved && event.preventDefault());

show(area(async () => {
  const opened = await openText(dir, file);
  let [before, , after] = split(opened.text);
  let source = opened.text;
  const page = el("div", { class: "page", contenteditable: "true", role: "textbox", "aria-multiline": "true", "aria-label": t("customer.html-editor.page", { name: path }), spellcheck: "true" });
  const text = el("textarea", { spellcheck: "false", autocapitalize: "none", autocomplete: "off", "aria-label": t("customer.edit-file.text", { name: path }), hidden: true });
  const { box, show: fail } = problem();
  const seen = () => !page.hidden;

  /* Steps back and forth. Every step is the whole text, because the browser's own memory does not know our changes. */
  let steps = [];
  let step = -1;
  let later = 0;

  function placeOf(node, offset) {
    const way = [offset];
    for (; node !== page; node = node.parentNode) way.unshift([...node.parentNode.childNodes].indexOf(node));
    return way;
  }
  const range = () => {
    const now = getSelection();
    return now.rangeCount > 0 && page.contains(now.getRangeAt(0).commonAncestorContainer) ? now.getRangeAt(0) : null;
  };
  let last = null;
  document.addEventListener("selectionchange", () => {
    if (!seen()) return;
    const now = range();
    if (now) last = now.cloneRange();
    if (now) states();
  });
  /** Where the cursor was before a dialog or a button took it. */
  function back() {
    page.focus();
    if (last && page.contains(last.commonAncestorContainer)) {
      getSelection().removeAllRanges();
      getSelection().addRange(last);
    }
  }

  const body = () => [...page.childNodes].map(write).join("");
  function remember() {
    clearTimeout(later);
    later = 0;
    const now = body();
    const at = range();
    const place = at && placeOf(at.startContainer, at.startOffset);
    if (steps[step]?.body === now) {
      steps[step].place = place;
      return;
    }
    steps = [...steps.slice(0, step + 1), { body: now, place }].slice(-STEPS);
    step = steps.length - 1;
    unsaved = before + now + after !== source;
  }
  const soon = () => {
    unsaved = true;
    clearTimeout(later);
    later = setTimeout(remember, 600);
  };
  function draw({ body: now, place }) {
    page.replaceChildren(read(now));
    if (!place) return;
    let node = page;
    const way = [...place];
    const offset = way.pop();
    for (const i of way) node = node.childNodes[i] ?? node;
    try {
      getSelection().collapse(node, Math.min(offset, node.nodeType === Node.TEXT_NODE ? node.length : node.childNodes.length));
    } catch {
      // A changed place is no reason to stop.
    }
  }
  function go(by) {
    if (later) remember();
    if (!steps[step + by]) return;
    step += by;
    draw(steps[step]);
    unsaved = before + steps[step].body + after !== source;
    page.focus();
  }

  /** One change by a button: a step of its own. */
  const act = (run) => () => {
    if (later) remember();
    back();
    run();
    remember();
    states();
    page.focus();
  };
  // Old, but every browser has it, and nothing newer changes marked text.
  const command = (name, value = null, css = false) => {
    document.execCommand("styleWithCSS", false, css);
    document.execCommand(name, false, value);
    // What the browser makes when it joins paragraphs is taken away again, but not what somebody chose.
    page.querySelectorAll("span:not([data-open], [data-raw])").forEach((s) => (s.dataset.own = ""));
  };

  /** The blocks that the marked text touches, the innermost ones. */
  function blocks() {
    const now = range();
    if (!now) return [];
    const all = [...page.querySelectorAll(BLOCK)].filter((b) => now.intersectsNode(b) && !b.closest(".kept"));
    const inner = all.filter((b) => !all.some((other) => other !== b && b.contains(other)));
    const nearest = (now.startContainer.nodeType === Node.ELEMENT_NODE ? now.startContainer : now.startContainer.parentElement).closest(BLOCK);
    return now.collapsed ? [nearest].filter((n) => n && page.contains(n) && n !== page) : inner;
  }

  function kindOf(name) {
    const own = blocks().filter((b) => /^(p|h[1-6]|pre)$/.test(b.localName));
    if (own.length === 0 || name === "blockquote") return command("formatBlock", `<${name}>`);
    for (const b of own) {
      const made = document.createElement(name);
      // The names and classes that the page gave it stay.
      if (b.dataset.open) made.dataset.open = change(b.dataset.open, name, {});
      made.dataset.look = b.dataset.look ?? "";
      made.style.cssText = b.style.cssText;
      made.append(...b.childNodes);
      b.replaceWith(made);
      last = document.createRange();
      last.selectNodeContents(made);
      last.collapse(false);
    }
    back();
  }

  function sized(size) {
    // The browser only knows seven sizes, so its marks are changed into the one that was chosen.
    command("fontSize", "7");
    page.querySelectorAll('font[size="7"]:not([data-open])').forEach((f) => {
      const made = el("span", { "data-own": "" });
      made.style.fontSize = size;
      made.append(...f.childNodes);
      f.replaceWith(made);
    });
  }

  const insert = (...nodes) => {
    const at = range();
    if (!at) return page.append(...nodes);
    at.deleteContents();
    for (const n of nodes.toReversed()) at.insertNode(n);
    at.setStartAfter(nodes.at(-1));
    at.collapse(true);
    last = at.cloneRange();
  };

  /** After the paragraph with the cursor, because a paragraph cannot hold these. */
  function insertBlock(...nodes) {
    const own = blocks().find((b) => /^(p|h[1-6]|pre)$/.test(b.localName));
    if (!own) return insert(...nodes);
    own.after(...nodes);
    last = document.createRange();
    last.setStartAfter(nodes.at(-1));
  }

  function align(value) {
    if (blocks().length === 0) command("formatBlock", "<p>");
    blocks().forEach((b) => b.style.setProperty("text-align", value));
  }

  /** What a dialog was given as an address, or the name of a file that it was given. */
  async function placeFor({ address, files }) {
    if (files.length > 0) {
      const [row] = await upload(dir || "/", [files[0]]);
      if (row.status !== 1) throw new Error(row.reason);
      return encodeURIComponent(files[0].name);
    }
    if (!address) throw new Error(t("customer.html-editor.either"));
    if (/^\s*(javascript|vbscript|data):/i.test(address)) throw new Error(t("customer.html-editor.badaddress"));
    return address;
  }
  const fromFile = (accept) => {
    const input = el("input", { type: "file", name: "files", id: "chosen-file", accept });
    return el("div", { class: "field" }, el("label", { for: "chosen-file" }, t("customer.html-editor.upload")), input);
  };

  const picture = () => ask({
    title: t("customer.html-editor.addpicture"),
    text: t("customer.html-editor.uploadhint"),
    fields: [
      { name: "address", label: t("customer.html-editor.address"), kind: "code" },
      fromFile("image/*"),
      { name: "alt", label: t("customer.html-editor.alt"), hint: t("customer.html-editor.althint") },
    ],
    submit: t("customer.html-editor.insert"),
    run: async (v) => {
      const src = await placeFor(v);
      return act(() => insert(kept(`<img src="${quoted(src)}" alt="${quoted(v.alt)}">`, "img")));
    },
  });

  const video = () => ask({
    title: t("customer.html-editor.addvideo"),
    fields: [{ name: "address", label: t("customer.html-editor.videoaddress"), kind: "code", required: true, hint: t("customer.html-editor.videohint") }],
    submit: t("customer.html-editor.insert"),
    run: async ({ address }) => {
      const one = /(?:youtube\.com\/(?:watch\?(?:.*&)?v=|shorts\/|embed\/)|youtu\.be\/)([\w-]{6,20})/.exec(address);
      const two = /vimeo\.com\/(?:video\/)?(\d{5,12})/.exec(address);
      if (!one && !two) throw new Error(t("customer.html-editor.novideo"));
      const src = one ? `https://www.youtube-nocookie.com/embed/${one[1]}` : `https://player.vimeo.com/video/${two[1]}`;
      return act(() => insert(kept(`<iframe src="${src}" width="560" height="315" title="${quoted(t("customer.html-editor.videotitle"))}" allowfullscreen></iframe>`, "iframe")));
    },
  });

  function linked() {
    const now = range() ?? last;
    const old = now && (now.startContainer.nodeType === Node.ELEMENT_NODE ? now.startContainer : now.startContainer.parentElement).closest(".page a");
    const marked = now && !now.collapsed;
    ask({
      title: t("customer.html-editor.addlink"),
      text: t("customer.html-editor.uploadhint"),
      fields: [
        { name: "address", label: t("customer.html-editor.address"), kind: "code", value: old?.dataset.open ? valueOf(old.dataset.open, "href") : "" },
        fromFile(),
        !old && !marked && { name: "words", label: t("customer.html-editor.linktext") },
      ].filter(Boolean),
      submit: t("customer.html-editor.insert"),
      run: async (v) => {
        const href = await placeFor(v);
        return act(() => {
          if (old) return void (old.dataset.open = change(old.dataset.open ?? "<a>", "a", { href }));
          const open = `<a href="${quoted(href)}">`;
          if (!marked) return insert(el("a", { href: "#", "data-open": open, "data-look": "" }, v.words || href));
          command("createLink", "#new");
          page.querySelectorAll('a[href="#new"]').forEach((a) => {
            a.setAttribute("href", "#");
            Object.assign(a.dataset, { open, look: "" });
          });
        });
      },
    });
  }

  const tabled = () => ask({
    title: t("customer.html-editor.addtable"),
    fields: [
      { name: "rows", label: t("customer.html-editor.rows"), kind: "number", min: 1, max: 100, value: 3, required: true },
      { name: "columns", label: t("customer.html-editor.columns"), kind: "number", min: 1, max: 20, value: 3, required: true },
      { name: "head", label: t("customer.html-editor.head"), kind: "checkbox", value: true },
    ],
    submit: t("customer.html-editor.insert"),
    run: async ({ rows, columns, head }) => act(() => {
      const row = (kind) => el("tr", {}, Array.from({ length: Number(columns) }, () => el(kind, {}, el("br"))));
      const body = el("tbody", {}, Array.from({ length: Math.max(0, Number(rows) - head) }, () => row("td")));
      insertBlock(el("table", {}, head && el("thead", {}, row("th")), body), el("p", {}, el("br")));
    }),
  });

  /** All texts that hold these words, in their order. */
  function places(words) {
    const out = [];
    const all = document.createTreeWalker(page, NodeFilter.SHOW_TEXT, (n) => (n.parentElement.closest(".kept") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT));
    for (let n = all.nextNode(); n; n = all.nextNode()) {
      const low = n.data.toLowerCase();
      for (let i = low.indexOf(words); i >= 0; i = low.indexOf(words, i + words.length)) out.push([n, i]);
    }
    return out;
  }
  const finder = el("input", { type: "search", id: "find-words", autocomplete: "off" });
  const swap = el("input", { type: "text", id: "find-with", autocomplete: "off" });
  const wanted = () => finder.value.toLowerCase();
  function next() {
    if (!wanted()) return finder.focus();
    if (!seen()) {
      const low = text.value.toLowerCase();
      const from = low.indexOf(wanted(), text.selectionEnd);
      const at = from < 0 ? low.indexOf(wanted()) : from;
      if (at < 0) return say(t("customer.html-editor.notfound"), "info");
      text.focus();
      return text.setSelectionRange(at, at + finder.value.length);
    }
    const all = places(wanted());
    if (all.length === 0) return say(t("customer.html-editor.notfound"), "info");
    const from = last;
    const [node, i] = all.find(([n, at]) => from && from.comparePoint(n, at) >= 0 && !(from.startContainer === n && from.startOffset === at)) ?? all[0];
    last = document.createRange();
    last.setStart(node, i);
    last.setEnd(node, i + finder.value.length);
    back();
    node.parentElement.scrollIntoView({ block: "center" });
  }
  function replaceAll() {
    if (!wanted()) return finder.focus();
    let n = 0;
    if (seen()) {
      act(() => {
        // From the end, so that the places before stay right.
        for (const [node, i] of places(wanted()).toReversed()) {
          node.replaceData(i, finder.value.length, swap.value);
          n += 1;
        }
      })();
    } else {
      const parts = [];
      const low = text.value.toLowerCase();
      let from = 0;
      for (let i = low.indexOf(wanted()); i >= 0; i = low.indexOf(wanted(), from)) {
        parts.push(text.value.slice(from, i), swap.value);
        from = i + finder.value.length;
        n += 1;
      }
      text.value = parts.join("") + text.value.slice(from);
      unsaved ||= n > 0;
    }
    say(many("customer.html-editor.replaced", n), "info");
  }
  const search = el("form", { class: "row", hidden: true, on: { submit: (e) => {
    e.preventDefault();
    next();
  } } },
  el("label", { for: "find-words" }, t("customer.html-editor.find")), finder,
  el("label", { for: "find-with" }, t("customer.html-editor.with")), swap,
  el("button", {}, t("customer.html-editor.next")), button(t("customer.html-editor.replace"), replaceAll));

  /* The tools. Letters show what they do, and every one has a name. */
  const toggles = [];
  function tool(shown, name, run, state) {
    const made = el("button", { type: "button", title: name, "aria-label": name, "aria-pressed": state && "false", on: { click: run, mousedown: (e) => e.preventDefault() } }, shown);
    if (state) toggles.push([made, state]);
    return made;
  }
  const simple = (shown, name, command_, state = true) => tool(shown, name, act(() => command(command_)), state && command_);
  const side = (shown, name, value) => tool(shown, name, act(() => align(value)), () => {
    const [first] = blocks();
    return Boolean(first) && getComputedStyle(first).textAlign.replace("start", "left") === value;
  });
  function choice(name, options, run) {
    const made = el("select", { "aria-label": name, title: name }, el("option", { value: "" }, name), options.map(([v, n]) => el("option", { value: v }, n)));
    made.addEventListener("change", () => {
      const { value } = made;
      made.value = "";
      if (value) act(() => run(value))();
    });
    return made;
  }
  function colour(name, run) {
    const made = el("input", { type: "color", id: name === t("customer.html-editor.fill") ? "colour-fill" : "colour-text", title: name });
    made.addEventListener("change", act(() => run(made.value)));
    return el("span", { class: "colour" }, el("label", { for: made.id }, name), made);
  }

  /** Looks of one text for another. */
  let brush = null;
  const TAKEN = ["bold", "italic", "underline", "strikeThrough"];
  const brushTool = tool(t("customer.html-editor.brush"), t("customer.html-editor.brushname"), () => {
    back();
    brush = brush ? null : {
      on: TAKEN.filter((c) => document.queryCommandState(c)),
      ...Object.fromEntries(["fontName", "foreColor"].map((c) => [c, document.queryCommandValue(c)])),
    };
    brushTool.setAttribute("aria-pressed", String(Boolean(brush)));
  });
  brushTool.setAttribute("aria-pressed", "false");
  page.addEventListener("mouseup", () => {
    const now = range();
    if (!brush || !now || now.collapsed) return;
    const { on, fontName, foreColor } = brush;
    brush = null;
    brushTool.setAttribute("aria-pressed", "false");
    act(() => {
      for (const c of TAKEN) if (document.queryCommandState(c) !== on.includes(c)) command(c);
      command("fontName", fontName, true);
      command("foreColor", foreColor, true);
    })();
  });

  const states = () => toggles.forEach(([made, state]) => {
    const on = String(typeof state === "string" ? document.queryCommandState(state) : state());
    if (made.getAttribute("aria-pressed") !== on) made.setAttribute("aria-pressed", on);
  });

  const tools = el("div", { class: "html-tools", role: "group", "aria-label": t("customer.html-editor.tools") },
    choice(t("customer.html-editor.kind"), KINDS.map(([v, key]) => [v, t(key)]), kindOf),
    choice(t("customer.html-editor.font"), FONTS.map((f) => [f, f.split(",")[0]]), (f) => command("fontName", f, true)),
    choice(t("customer.html-editor.size"), SIZES.map((s) => [s, s]), sized),
    choice(t("customer.html-editor.height"), HEIGHTS.map((h) => [h, h]), (h) => blocks().forEach((b) => (b.style.lineHeight = h))),
    el("span", { class: "tools" },
      simple(el("b", {}, "B"), t("customer.html-editor.bold"), "bold"),
      simple(el("i", {}, "I"), t("customer.html-editor.italic"), "italic"),
      simple(el("u", {}, "U"), t("customer.html-editor.underline"), "underline"),
      simple(el("s", {}, "S"), t("customer.html-editor.strike"), "strikeThrough"),
      simple("x²", t("customer.html-editor.superscript"), "superscript"),
      simple("x₂", t("customer.html-editor.subscript"), "subscript"),
      tool(t("customer.html-editor.clear"), t("customer.html-editor.clearname"), act(() => command("removeFormat"))),
      brushTool),
    colour(t("customer.html-editor.colour"), (c) => command("foreColor", c, true)),
    colour(t("customer.html-editor.fill"), (c) => command("hiliteColor", c, true)),
    el("span", { class: "tools" },
      simple("•", t("customer.html-editor.bullets"), "insertUnorderedList"),
      simple("1.", t("customer.html-editor.numbers"), "insertOrderedList"),
      side("⇤", t("customer.html-editor.left"), "left"),
      side("↔", t("customer.html-editor.center"), "center"),
      side("⇥", t("customer.html-editor.right"), "right"),
      side("☰", t("customer.html-editor.justify"), "justify"),
      simple("→", t("customer.html-editor.indent"), "indent", false),
      simple("←", t("customer.html-editor.outdent"), "outdent", false)),
    el("span", { class: "tools" },
      tool(t("customer.html-editor.picture"), t("customer.html-editor.addpicture"), picture),
      tool(t("customer.html-editor.video"), t("customer.html-editor.addvideo"), video),
      tool(t("customer.html-editor.link"), t("customer.html-editor.addlink"), linked),
      tool(t("customer.html-editor.unlink"), t("customer.html-editor.unlinkname"), act(() => {
        const at = range();
        const old = at && (at.startContainer.nodeType === Node.ELEMENT_NODE ? at.startContainer : at.startContainer.parentElement).closest(".page a");
        if (old && at.collapsed) old.replaceWith(...old.childNodes);
        else command("unlink");
      })),
      tool(t("customer.html-editor.table"), t("customer.html-editor.addtable"), tabled),
      tool("―", t("customer.html-editor.line"), act(() => insertBlock(el("hr"))))));
  const basic = el("div", { class: "row" },
    tool(t("customer.html-editor.undo"), t("customer.html-editor.undo"), () => (seen() ? go(-1) : text.focus() ?? document.execCommand("undo"))),
    tool(t("customer.html-editor.redo"), t("customer.html-editor.redo"), () => (seen() ? go(1) : text.focus() ?? document.execCommand("redo"))),
    tool(t("customer.html-editor.search"), t("customer.html-editor.searchname"), () => {
      search.hidden = !search.hidden;
      if (!search.hidden) finder.focus();
    }));

  page.addEventListener("beforeinput", (event) => {
    if (event.inputType === "historyUndo" || event.inputType === "historyRedo") {
      event.preventDefault();
      go(event.inputType === "historyUndo" ? -1 : 1);
    }
  });
  page.addEventListener("keydown", (event) => {
    if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
    const key = event.key.toLowerCase();
    if (key !== "z" && key !== "y") return;
    event.preventDefault();
    go(key === "y" || event.shiftKey ? 1 : -1);
  });
  // Markup from elsewhere would become part of this page, so only its text comes in.
  page.addEventListener("paste", (event) => {
    event.preventDefault();
    if (later) remember();
    document.execCommand("insertText", false, event.clipboardData.getData("text/plain"));
    remember();
  });
  page.addEventListener("drop", (event) => event.preventDefault());
  page.addEventListener("click", (event) => event.target.closest("a") && event.preventDefault());
  page.addEventListener("auxclick", (event) => event.target.closest("a") && event.preventDefault());
  page.addEventListener("input", (event) => {
    if (event.inputType?.startsWith("delete")) {
      page.querySelectorAll("span:not([data-open], [data-raw], [data-own])").forEach((s) => s.replaceWith(...s.childNodes));
    }
    if (event.inputType === "insertParagraph") {
      const now = range()?.startContainer;
      const made = (now?.nodeType === Node.ELEMENT_NODE ? now : now?.parentElement)?.closest("[data-open]");
      // The browser copies the element, and a name may be on a page once.
      if (made && page.contains(made) && valueOf(made.dataset.open, "id")) made.dataset.open = change(made.dataset.open, made.dataset.name ?? made.localName, { id: null });
    }
    soon();
  });
  text.addEventListener("input", () => (unsaved = true));
  document.execCommand("defaultParagraphSeparator", false, "p");

  const whole = () => (seen() ? before + body() + after : text.value);
  const mode = button(t("customer.html-editor.source"), () => {
    fail(null);
    if (seen()) {
      text.value = whole();
      page.hidden = tools.hidden = true;
      text.hidden = false;
      mode.firstChild.data = t("customer.html-editor.pageview");
      return text.focus();
    }
    if (!drawPage(text.value)) return;
    page.focus();
  });
  function drawPage(all) {
    let middle;
    [before, middle, after] = split(all);
    try {
      page.replaceChildren(read(middle));
      if (body() !== middle) throw new Error("the page would change by itself");
    } catch {
      page.replaceChildren();
      page.hidden = tools.hidden = true;
      text.hidden = false;
      text.value = all;
      mode.firstChild.data = t("customer.html-editor.pageview");
      fail(new Error(t("customer.html-editor.onlysource")));
      return false;
    }
    page.hidden = tools.hidden = false;
    text.hidden = true;
    mode.firstChild.data = t("customer.html-editor.source");
    [steps, step] = [[{ body: middle, place: null }], 0];
    return true;
  }

  const save = el("button", { type: "button", class: "main", on: { click: async () => {
    if (save.getAttribute("aria-disabled")) return;
    save.setAttribute("aria-disabled", "true");
    fail(null);
    const now = whole();
    try {
      await opened.save(now, () => {
        source = now;
        unsaved = whole() !== now;
      });
    } catch (error) {
      fail(error);
    } finally {
      save.removeAttribute("aria-disabled");
    }
  } } }, t("customer.edit-file.save"));

  drawPage(opened.text);
  return [
    el("p", {}, link(t("customer.edit-file.back"), screenAt("files", dir ? { dir } : {})), " ", code(path)),
    note("info", t("customer.html-editor.limits")),
    box,
    el("section", { class: "editor", "aria-label": t("customer.html-editor.name") },
      el("div", { class: "html-bar" }, el("div", { class: "row" }, basic, mode, save), tools, search),
      page, text),
  ];
}));
