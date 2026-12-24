import { bytes, button, code, el, facts, link, note, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { area, empty, path as steps, query, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const [root, at, path, find, commit, view] = ["root", "at", "path", "find", "commit", "view"].map(query);
const skip = Math.max(0, Math.trunc(Number(query("skip"))) || 0);
const PAGE = 50;
const views = { commits: memory(), files: memory() };

/** The address of another part. What is empty is left out. */
const to = (more) => screenAt("repository-history", Object.fromEntries(Object.entries({ root, at, ...more }).filter(([, v]) => v)));
const ask = (name, more) => uapi(`PanelKeelApps/${name}`, { repository_root: root, at, ...more });
const short = (id) => id.slice(0, 10);

const top = area(async () => {
  const { branches, tags } = await ask("get_repository_names");
  const place = el("select", { id: "point", on: { change: () => location.assign(to({ at: place.value, path, view })) } },
    el("option", { value: "" }, t("customer.repository-history.current")),
    branches.map((name) => el("option", { value: name, selected: name === at }, t("customer.repository-history.branches", { name }))),
    tags.map((name) => el("option", { value: name, selected: name === at }, t("customer.repository-history.tags", { name }))));
  // A commit that somebody looks at is neither.
  if (at && ![...branches, ...tags].includes(at)) place.append(el("option", { value: at, selected: true }, short(at)));
  return [
    el("p", {}, link(t("customer.repository-history.repositories"), screenAt("repositories")), " ", code(root)),
    el("div", { class: "row" },
      el("label", { for: "point" }, t("customer.repository-history.point")), place,
      link(t("customer.repository-history.commits"), to({})),
      link(t("customer.repository-history.files"), to({ view: "files" }))),
  ];
});

const commits = () => area(async () => {
  const { commits: all, more } = await ask("list_commits", { path, find, skip });
  const text = el("input", { type: "search", id: "find", value: find });
  text.value = find;
  const search = el("form", { class: "row", on: { submit: (e) => {
    e.preventDefault();
    location.assign(to({ path, find: text.value.trim() }));
  } } }, el("label", { for: "find" }, t("customer.repository-history.find")), text, el("button", {}, t("customer.repository-history.search")));
  return section(
    t("customer.repository-history.commits"),
    {},
    path && el("p", {}, t("customer.repository-history.only", { path }), " ", link(t("customer.repository-history.all"), to({}))),
    search,
    table({
      name: t("customer.repository-history.commits"),
      rows: all.map((c, order) => ({ ...c, order })),
      empty: empty(t("customer.repository-history.none")),
      columns: [
        { name: t("customer.repository-history.message"), value: (c) => c.message, sort: (c) => c.order, show: (c) => link(c.message.split("\n")[0] || short(c.identifier), to({ commit: c.identifier })), wide: true },
        { name: t("customer.repository-history.author"), value: (c) => c.author.replace(/ <.*/, "") },
        { name: t("customer.repository-history.time"), value: (c) => c.date, show: (c) => timeOf(c.date) },
      ],
    }, views.commits),
    el("div", { class: "row" },
      skip > 0 && link(t("customer.repository-history.newer"), to({ path, find, skip: Math.max(0, skip - PAGE) })),
      Boolean(more) && link(t("customer.repository-history.older"), to({ path, find, skip: skip + PAGE }))),
  );
});

/** The lines of a change. Their first letter says what they are, so colours only help. */
function changesOf(text) {
  const kinds = { "+": "added", "-": "removed", "@": "place" };
  return el("pre", { class: "diff", tabindex: "0", "aria-label": t("customer.repository-history.changes") },
    text.split("\n").map((line) => {
      const kind = /^(\+\+\+|---|diff )/.test(line) ? "name" : kinds[line[0]];
      return kind ? el("span", { class: kind }, `${line}\n`) : `${line}\n`;
    }));
}

const one = () => area(async () => {
  const { commit: c, parents, changes, cut } = await uapi("PanelKeelApps/get_commit", { repository_root: root, at: commit });
  const [title, ...rest] = c.message.split("\n");
  return [
    section(
      title || short(c.identifier),
      {},
      rest.join("\n").trim() && el("p", { class: "lines" }, rest.join("\n").trim()),
      facts([
        [t("customer.repository-history.author"), c.author],
        [t("customer.repository-history.time"), timeOf(c.date)],
        [t("customer.repository-history.number"), code(c.identifier)],
        parents.length > 0 && [t("customer.repository-history.before"), parents.flatMap((p) => [link(short(p), to({ commit: p })), " "])],
      ].filter(Boolean)),
      el("p", {}, link(t("customer.repository-history.look"), to({ at: c.identifier, view: "files" }))),
    ),
    section(
      t("customer.repository-history.changes"),
      {},
      Boolean(cut) && note("info", t("customer.repository-history.cut")),
      changes.trim() ? changesOf(changes.trim()) : empty(t("customer.repository-history.nochanges")),
    ),
  ];
});

const names = path.split("/").filter(Boolean);
const way = () => steps(t("customer.repository-history.path"), [
  [t("customer.repository-history.files"), to({ view: "files" })],
  ...names.map((name, i) => [name, to({ view: "files", path: names.slice(0, i + 1).join("/") })]),
]);

const files = () => area(async () => {
  const all = await ask("list_repository_folder", { path });
  const place = (e) => to({ view: e.kind === "folder" ? "files" : "file", path: [...names, e.name].join("/") });
  return section(
    t("customer.repository-history.files"),
    {},
    way(),
    table({
      name: t("customer.repository-history.files"),
      rows: all.map((e, order) => ({ ...e, order })),
      empty: empty(t("customer.repository-history.nofiles")),
      columns: [
        { name: t("customer.repository-history.file"), value: (e) => e.name, sort: (e) => e.order, show: (e) => (e.kind === "module" ? e.name : link(e.kind === "folder" ? `${e.name}/` : e.name, place(e))), wide: true },
        { name: t("customer.repository-history.size"), value: (e) => e.size, show: (e) => ({ file: bytes(e.size), link: t("customer.repository-history.link"), module: t("customer.repository-history.module") })[e.kind] ?? "" },
      ],
      actions: (e) => button(t("customer.repository-history.filehistory"), () => location.assign(to({ path: [...names, e.name].join("/") })), { about: e.name }),
    }, views.files),
  );
});

const file = () => area(async () => {
  const found = await ask("get_repository_file", { path });
  return section(
    names.at(-1),
    { actions: button(t("customer.repository-history.filehistory"), () => location.assign(to({ path }))) },
    way(),
    el("p", { class: "hint" }, bytes(found.size)),
    found.is_text ? el("pre", { tabindex: "0", "aria-label": names.at(-1) }, found.text) : note("info", t("customer.repository-history.nottext")),
  );
});

show(top, commit ? one() : ({ files, file }[view] ?? commits)());
