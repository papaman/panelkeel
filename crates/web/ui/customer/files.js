import { button, bytes, code, el, each, facts, hidden as unseen, icon, link, many, note, t, timeOf } from "../kit/dom.js";
import { SignedOut, base, screenAt, uapi, uapiWithNotes, upload } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, path, query, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const TRASH = ".trash";
const ARCHIVES = { zip: ".zip", "tar.gz": ".tar.gz", "tar.bz2": ".tar.bz2", tar: ".tar" };
/** Larger ones are for a program on the visitor's own computer. */
const MOST_TEXT = 2 * 1048576;

/** Paths go from the home folder and have no slash at the ends. */
const clean = (path) => path.split("/").filter((p) => p && p !== ".").join("/");
const join = (dir, name) => (dir ? `${dir}/${name}` : name);
const shown = (dir) => (dir ? dir : t("customer.files.home"));
const here = clean(query("dir"));
const word = query("search");
const hidden = query("hidden") === "1";
const at = (dir, more = {}) => screenAt("files", { ...(dir && { dir }), ...(hidden && { hidden: 1 }), ...more });
const view = memory();
/** Names of the chosen rows. */
let chosen = new Set();
let home = "";

const isText = (f) => f.type === "file" && f.size <= MOST_TEXT && /^text\/|json|xml|javascript|php|x-sh|perl|python|sql|yaml|x-empty/.test(f.mimetype);
const isArchive = (f) => f.type === "file" && /\.(zip|tar|tgz|tbz|gz|bz2)$/i.test(f.file);
const press = (text, href, about) => el("a", { class: "button", href }, text, unseen(` ${about}`));
const download = (path, about) => press(t("customer.files.download"), `${base}/files/download?${new URLSearchParams({ path })}`, about);
const editor = (dir, file) => screenAt("edit-file", { ...(dir && { dir }), file });

/** Each folder above has a link. */
function way(dir, last) {
  const parts = dir ? dir.split("/") : [];
  const steps = [[t("customer.files.home"), at("")], ...parts.map((name, i) => [name, at(parts.slice(0, i + 1).join("/"))])];
  return path(t("customer.files.path"), last ? [...steps, [last]] : steps);
}

const kindOf = (f) => ({ dir: t("customer.files.folder"), link: t("customer.files.link"), file: f.mimetype }[f.type] ?? t("customer.files.other"));

function nameOf(f, name = f.file) {
  if (f.type === "dir") return link(name, at(join(here, f.file)));
  return button(name, () => details(f), { kind: "quiet" });
}

const load = async () => {
  let listed;
  [listed, home] = await Promise.all([
    uapi("Fileman/list_files", { dir: here || "/", include_mime: 1, include_permissions: 1, show_hidden: hidden ? 1 : 0 }),
    home || uapi("Variables/get_user_information", { name: "home" }).then((d) => d.home),
  ]);
  const rows = [...listed.dirs, ...listed.files];
  chosen = new Set([...chosen].filter((name) => rows.some((f) => f.file === name)));
  const bulk = el("div", { class: "row", role: "status" });
  const boxes = [];
  const draw = () => {
    const what = [...chosen];
    boxes.forEach((b) => (b.checked = chosen.has(b.value)));
    bulk.replaceChildren(...(what.length === 0 ? [] : [
      el("span", {}, many("customer.files.chosen", what.length)),
      button(t("customer.files.copy"), () => carry("copy", what)),
      button(t("customer.files.move"), () => carry("move", what)),
      button(t("customer.files.compress"), () => pack(what)),
      button(t("customer.files.delete"), () => discard(what), { kind: "danger" }),
    ]));
  };
  const box = (f) => {
    const made = el("input", { type: "checkbox", value: f.file, "aria-label": t("customer.files.choose", { name: f.file }) });
    made.checked = chosen.has(f.file);
    made.addEventListener("change", () => {
      made.checked ? chosen.add(f.file) : chosen.delete(f.file);
      draw();
    });
    boxes.push(made);
    return made;
  };
  const all = button(t("customer.files.all"), () => {
    chosen = chosen.size === rows.length ? new Set() : new Set(rows.map((f) => f.file));
    draw();
  });
  draw();
  return [
    section(
      shown(here),
      {
        actions: [
          button(t("customer.files.upload"), () => send(), { kind: "main" }),
          button(t("customer.files.newfolder"), () => make("folder")),
          button(t("customer.files.newfile"), () => make("file")),
          button(t("customer.files.search"), lookFor),
        ],
      },
      way(here),
      rows.length > 0 && el("div", { class: "row" }, all, bulk),
      table(
        {
          name: shown(here),
          rows,
          empty: empty(t("customer.files.empty")),
          find: t("customer.files.find"),
          columns: [
            {
              name: t("customer.files.file"),
              value: (f) => f.file,
              // Folders come first, as in every file manager.
              sort: (f) => (f.type === "dir" ? "0" : "1") + f.file,
              show: (f) => el("div", { class: "item" }, box(f), icon(f.type === "dir" ? "files" : "file"), el("span", {}, f.type === "dir" && unseen(`${t("customer.files.folder")} `), nameOf(f))),
              wide: true,
            },
            { name: t("customer.files.size"), value: (f) => (f.type === "dir" ? -1 : f.size), show: (f) => (f.type === "dir" ? "" : bytes(f.size)), number: true },
            { name: t("customer.files.changed"), value: (f) => f.mtime, show: (f) => timeOf(f.mtime) },
            { name: t("customer.files.permissions"), value: (f) => mode(f), show: (f) => code(mode(f)) },
          ],
          actions: (f) => [
            isText(f) && press(t("customer.files.edit"), editor(here, f.file), f.file),
            isArchive(f) && button(t("customer.files.extract"), () => extract(f.file), { about: f.file }),
            f.type === "file" && download(join(here, f.file), f.file),
            button(t("customer.files.more"), () => details(f), { about: f.file }),
          ],
        },
        view,
      ),
      el("div", { class: "row" },
        link(t(hidden ? "customer.files.nothidden" : "customer.files.hidden"), screenAt("files", { ...(here && { dir: here }), ...(!hidden && { hidden: 1 }) })),
        link(t("customer.files.opentrash"), at(TRASH))),
    ),
  ];
};
const folder = area(word || here === TRASH ? () => [] : load);

const mode = (f) => String(f.nicemode).padStart(3, "0");

/** What a file is, and everything that can be done with it. */
function details(f) {
  const box = showDialog({
    title: f.file,
    content: [
      facts([
        [t("customer.files.kind"), kindOf(f)],
        f.type !== "dir" && [t("customer.files.size"), bytes(f.size)],
        [t("customer.files.changed"), timeOf(f.mtime)],
        [t("customer.files.permissions"), code(mode(f))],
        [t("customer.files.path"), code(join(here, f.file))],
      ]),
      el("div", { class: "row" },
        f.type === "file" && el("a", { class: "button", href: editor(here, f.file) }, t("customer.files.edit")),
        f.type === "file" && /\.(s?html?|xhtml)$/i.test(f.file) && el("a", { class: "button", href: screenAt("html-editor", { ...(here && { dir: here }), file: f.file }) }, t("customer.files.edithtml")),
        f.type === "dir" && el("a", { class: "button", href: at(join(here, f.file)) }, t("customer.files.open")),
        [["rename", rename], ["copy", (n) => carry("copy", [n])], ["move", (n) => carry("move", [n])], ["compress", (n) => pack([n])],
          f.type !== "link" && ["permissions", () => permissions(f)], ["delete", (n) => discard([n])]].filter(Boolean)
          .map(([name, run]) => button(texts[name], () => { box.close(); run(f.file); }, { kind: name === "delete" ? "danger" : "" }))),
    ],
  });
}
const texts = {
  rename: t("customer.files.rename"),
  copy: t("customer.files.copy"),
  move: t("customer.files.move"),
  compress: t("customer.files.compress"),
  permissions: t("customer.files.permissions"),
  delete: t("customer.files.delete"),
};

const describe = (names) => (names.length === 1 ? names[0] : many("customer.files.items", names.length));

/** Does one thing after the other for all names, and stops at the first that fails. */
async function forAll(names, work, done) {
  let count = 0;
  for (const name of names) {
    try {
      await work(name);
    } catch (error) {
      if (error instanceof SignedOut || count === 0) throw error;
      say(t("customer.files.some", { done: count, all: names.length, name, reason: error.message }), "bad");
      return folder.reload;
    }
    count++;
    chosen.delete(name);
  }
  say(done);
  return folder.reload;
}

function carry(how, names) {
  const copies = how === "copy";
  const what = describe(names);
  ask({
    title: t(copies ? "customer.files.copytitle" : "customer.files.movetitle", { what }),
    fields: [{ name: "to", label: t("customer.files.to"), kind: "code", value: here, hint: t("customer.files.folderhint") }],
    submit: texts[how],
    run: async ({ to }) => {
      const dir = clean(to);
      return forAll(
        names,
        (name) => uapi(`Fileman/${how}_file`, { source: join(here, name), destination: join(dir, name) }),
        t(copies ? "customer.files.copied" : "customer.files.moved", { what, to: shown(dir) }),
      );
    },
  });
}

function pack(names) {
  const what = describe(names);
  ask({
    title: t("customer.files.packtitle", { what }),
    fields: [
      { name: "name", label: t("customer.files.packname"), kind: "code", required: true, value: names.length === 1 ? names[0] : here.split("/").at(-1) || "files" },
      { name: "type", label: t("customer.files.packkind"), kind: "select", options: Object.entries(ARCHIVES) },
    ],
    submit: texts.compress,
    run: async ({ name, type }) => {
      const file = name.endsWith(ARCHIVES[type]) ? name : name + ARCHIVES[type];
      await uapi("Fileman/compress_files", { source: names.map((n) => join(here, n)), destination: join(here, file), type });
      chosen.clear();
      say(t("customer.files.packed", { name: file }));
      return folder.reload;
    },
  });
}

function extract(name) {
  ask({
    title: t("customer.files.extracttitle", { name }),
    text: t("customer.files.extracttext"),
    fields: [{ name: "to", label: t("customer.files.to"), kind: "code", value: here, hint: t("customer.files.folderhint") }],
    submit: t("customer.files.extract"),
    run: async ({ to }) => {
      const dir = clean(to);
      await uapi("Fileman/extract_file", { source: join(here, name), destination: dir || "/" });
      say(t("customer.files.extracted", { name, to: shown(dir) }));
      return folder.reload;
    },
  });
}

function discard(names) {
  const what = describe(names);
  ask({
    title: t("customer.files.deletetitle", { what }),
    text: t("customer.files.deletetext"),
    submit: texts.delete,
    danger: true,
    run: () => forAll(names, (name) => uapi("Fileman/trash_file", { path: join(here, name) }), t("customer.files.deleted", { what })),
  });
}

function rename(old) {
  ask({
    title: t("customer.files.renametitle", { name: old }),
    fields: [{ name: "name", label: t("customer.files.newname"), kind: "code", required: true, value: old }],
    submit: texts.rename,
    run: async ({ name }) => {
      await uapi("Fileman/rename_file", { source: join(here, old), destination: join(here, name) });
      say(t("customer.files.renamed", { old, name }));
      return folder.reload;
    },
  });
}

function permissions(f) {
  ask({
    title: t("customer.files.permissionstitle", { name: f.file }),
    fields: [{ name: "mode", label: t("customer.files.mode"), kind: "code", required: true, value: mode(f), pattern: "[0-7]{3}", hint: t("customer.files.modehint") }],
    submit: texts.permissions,
    run: async (v) => {
      await uapi("Fileman/set_permissions", { path: join(here, f.file), permissions: v.mode.padStart(4, "0") });
      say(t("customer.files.modeset", { name: f.file, mode: v.mode }));
      return folder.reload;
    },
  });
}

function make(what) {
  const isFolder = what === "folder";
  ask({
    title: t(isFolder ? "customer.files.newfolder" : "customer.files.newfile"),
    fields: [{ name: "name", label: t("customer.files.file"), kind: "code", required: true }],
    submit: t(isFolder ? "customer.files.newfolder" : "customer.files.newfile"),
    run: async ({ name }) => {
      await uapi(`Fileman/${isFolder ? "mkdir" : "mkfile"}`, { path: here || "/", name });
      say(t(isFolder ? "customer.files.madefolder" : "customer.files.madefile", { name }));
      return folder.reload;
    },
  });
}

/** With `files`, for example dropped ones, only asks whether to replace. */
function send(files) {
  const bar = el("progress", { max: 1, value: 0, hidden: true, "aria-label": t("customer.files.sending") });
  ask({
    title: t("customer.files.uploadtitle", { dir: shown(here) }),
    text: files && files.map((f) => f.name).join(", "),
    fields: [
      !files && { name: "files", label: t("customer.files.choosefiles"), kind: "file", multiple: true, required: true },
      field({ name: "overwrite", label: t("customer.files.replace"), kind: "checkbox" }),
      bar,
    ],
    submit: t("customer.files.upload"),
    run: async (v) => {
      const sent = files ?? v.files;
      bar.hidden = false;
      try {
        const rows = await upload(here || "/", sent, { overwrite: v.overwrite, progress: (part) => (bar.value = part) });
        const bad = rows.filter((r) => r.status !== 1);
        if (bad.length) {
          folder.reload();
          throw new Error(t("customer.files.notsent", { done: rows.length - bad.length, all: rows.length, name: bad[0].file, reason: bad[0].reason }));
        }
        say(many("customer.files.sent", rows.length));
        return folder.reload;
      } finally {
        bar.hidden = true;
      }
    },
  });
}

function lookFor() {
  ask({
    title: t("customer.files.searchtitle", { dir: shown(here) }),
    fields: [{ name: "word", label: t("customer.files.word"), kind: "code", required: true }],
    submit: t("customer.files.search"),
    run: async (v) => location.assign(at(here, { search: v.word })),
  });
}

const results = () => area(async () => {
  const pattern = `(?i)${word.replace(/[^\p{L}\p{N}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`)}`;
  const [{ data: found, notes }, root] = await Promise.all([
    uapiWithNotes("Fileman/search", { dir: here || "/", regex: pattern, mimeinfo: 0, attributes: "type|size|mtime" }),
    uapi("Variables/get_user_information", { name: "home" }).then((d) => d.home),
  ]);
  const rows = found.map((f) => {
    const path = clean(f.file.startsWith(`${root}/`) ? f.file.slice(root.length) : f.file);
    return { ...f, name: path.split("/").at(-1), dir: path.split("/").slice(0, -1).join("/") };
  });
  return section(
    t("customer.files.results", { word, dir: shown(here) }),
    {},
    way(here, t("customer.files.search")),
    // Such as that the search took too long.
    notes.map((text) => note("warn", el("p", {}, text))),
    table({
      name: t("customer.files.search"),
      rows,
      empty: empty(t("customer.files.noresults")),
      find: t("customer.files.findresult"),
      columns: [
        { name: t("customer.files.file"), value: (f) => f.name, show: (f) => (f.type === "dir" ? link(f.name, at(join(f.dir, f.name))) : f.name) },
        { name: t("customer.files.inside"), value: (f) => f.dir, show: (f) => link(shown(f.dir), at(f.dir)), wide: true },
        { name: t("customer.files.size"), value: (f) => (f.type === "dir" ? -1 : f.size), show: (f) => (f.type === "dir" ? "" : bytes(f.size)), number: true },
        { name: t("customer.files.changed"), value: (f) => f.mtime, show: (f) => timeOf(f.mtime) },
      ],
      actions: (f) => [f.type === "file" && download(join(f.dir, f.name), f.name)],
    }),
  );
});

const trash = () => {
  const content = area(async () => {
    // It does not exist before something is deleted.
    const top = await uapi("Fileman/list_files", { dir: "/", show_hidden: 1, types: "dir", only_these_files: TRASH });
    const listed = top.dirs.length ? await uapi("Fileman/list_files", { dir: TRASH, show_hidden: 1 }) : { dirs: [], files: [] };
    const rows = [...listed.dirs, ...listed.files].filter((f) => f.file !== ".panelkeel.json");
    return section(
      t("customer.files.trash"),
      {
        about: t("customer.files.trashabout"),
        actions: rows.length > 0 && button(t("customer.files.clear"), () => clear(content), { kind: "danger" }),
      },
      way("", t("customer.files.trash")),
      table({
        name: t("customer.files.trash"),
        rows,
        empty: empty(t("customer.files.trashempty")),
        find: t("customer.files.findtrash"),
        columns: [
          { name: t("customer.files.file"), value: (f) => f.file, wide: true },
          { name: t("customer.files.size"), value: (f) => (f.type === "dir" ? -1 : f.size), show: (f) => (f.type === "dir" ? "" : bytes(f.size)), number: true },
          { name: t("customer.files.changed"), value: (f) => f.mtime, show: (f) => timeOf(f.mtime) },
        ],
        actions: (f) => [
          button(t("customer.files.restore"), () => restore(f.file, content), { about: f.file }),
          button(t("customer.files.forever"), () => forever(f.file, content), { about: f.file, kind: "danger" }),
        ],
      }),
    );
  });
  return content;
};

async function restore(name, content) {
  try {
    const { path } = await uapi("Fileman/restore_from_trash", { path: join(TRASH, name) });
    say(t("customer.files.restored", { name, to: path }));
    content.reload();
  } catch (error) {
    if (!(error instanceof SignedOut)) say(error.message, "bad");
  }
}

function forever(name, content) {
  ask({
    title: t("customer.files.forevertitle", { name }),
    text: t("customer.files.forevertext"),
    submit: t("customer.files.forever"),
    danger: true,
    run: async () => {
      await uapi("Fileman/delete_from_trash", { path: join(TRASH, name) });
      say(t("customer.files.gone", { name }));
      return content.reload;
    },
  });
}

function clear(content) {
  ask({
    title: t("customer.files.cleartitle"),
    text: t("customer.files.cleartext"),
    submit: t("customer.files.clear"),
    danger: true,
    run: async () => {
      await uapi("Fileman/empty_trash");
      say(t("customer.files.cleared"));
      return content.reload;
    },
  });
}

// Files that are dropped anywhere on the folder go into it.
for (const name of ["dragover", "dragleave", "drop"]) {
  folder.addEventListener(name, (event) => {
    if (!event.dataTransfer?.types.includes("Files")) return;
    event.preventDefault();
    folder.classList.toggle("drop", name === "dragover");
    if (name === "drop" && event.dataTransfer.files.length) send([...event.dataTransfer.files]);
  });
}

show(word ? results() : here === TRASH ? trash() : folder);
