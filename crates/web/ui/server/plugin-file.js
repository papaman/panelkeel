import { button, code, el, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { empty, say, section, show } from "../kit/screen.js";
import { table } from "../kit/table.js";
import { base64, save } from "../shared/file.js";

const GROUPS = ["email", "files", "databases", "domains", "metrics", "security", "software", "advanced", "preferences"];
const ID = "[A-Za-z0-9_\\-]+";
const groups = [];
const links = [];

const groupName = (id) => groups.find((g) => g.id === id)?.name ?? t(`groups.${id}`);
const order = (value) => ({ name: "order", label: t("server.plugin-file.order"), kind: "number", min: 1, max: 99, required: true, value, hint: t("server.plugin-file.orderhint") });

/** Puts `item` in the place of `old`, or at the end. */
function put(list, old, item) {
  if (list.some((other) => other !== old && other.id === item.id)) throw new Error(t("server.plugin-file.twice", { id: item.id }));
  if (old) list[list.indexOf(old)] = item;
  else list.push(item);
  draw();
}

function editGroup(old) {
  ask({
    title: t(old ? "server.plugin-file.editgroup" : "server.plugin-file.addgroup"),
    fields: [
      { name: "name", label: t("server.plugin-file.label"), required: true, most: 100, value: old?.name },
      { name: "id", label: t("server.plugin-file.id"), kind: "code", required: true, pattern: ID, hint: t("server.plugin-file.idhint"), value: old?.id },
      order(old?.order ?? 50),
    ],
    submit: t("server.plugin-file.keep"),
    run: (v) => {
      put(groups, old, { id: v.id, name: v.name, order: Number(v.order) });
      if (old) links.filter((l) => l.group === old.id).forEach((l) => (l.group = v.id));
      draw();
    },
  });
}

function editLink(old) {
  ask({
    title: t(old ? "server.plugin-file.editlink" : "server.plugin-file.addlink"),
    fields: [
      { name: "name", label: t("server.plugin-file.label"), required: true, most: 100, value: old?.name },
      { name: "id", label: t("server.plugin-file.id"), kind: "code", required: true, pattern: ID, hint: t("server.plugin-file.idhint"), value: old?.id },
      { name: "group", label: t("server.plugin-file.group"), kind: "select", value: old?.group, options: [...groups.map((g) => g.id), ...GROUPS].map((id) => [id, groupName(id)]) },
      order(old?.order ?? 50),
      { name: "uri", label: t("server.plugin-file.uri"), kind: "code", required: true, value: old?.uri, hint: t("server.plugin-file.urihint") },
      { name: "icon", label: t("server.plugin-file.icon"), kind: "file", required: !old, hint: t(old ? "server.plugin-file.iconkept" : "server.plugin-file.iconhint") },
      { name: "listed", label: t("server.plugin-file.listed"), kind: "checkbox", value: old?.listed ?? true, hint: t("server.plugin-file.listedhint") },
    ],
    submit: t("server.plugin-file.keep"),
    run: async (v) => {
      const icon = v.icon.length > 0 ? await base64(v.icon[0]) : old?.icon;
      if (!icon) throw new Error(t("server.plugin-file.iconhint"));
      put(links, old, { id: v.id, name: v.name, group: v.group, order: Number(v.order), uri: v.uri, listed: v.listed, icon });
    },
  });
}

function drop(list, item) {
  list.splice(list.indexOf(item), 1);
  // A link cannot stay in a group that is gone.
  if (list === groups) links.filter((l) => l.group === item.id).forEach((l) => (l.group = "preferences"));
  draw();
}

const items = el("div", {});
function draw() {
  const row = (kind, list, edit) => (item) => ({ kind, item, edit: () => edit(item), drop: () => drop(list, item) });
  items.replaceChildren(
    table({
      name: t("server.plugin-file.items"),
      rows: [...groups.map(row("group", groups, editGroup)), ...links.map(row("link", links, editLink))],
      empty: empty(t("server.plugin-file.none")),
      columns: [
        { name: t("server.plugin-file.label"), value: (r) => r.item.name },
        { name: t("server.plugin-file.kind"), value: (r) => t(r.kind === "link" ? "server.plugin-file.link" : "server.plugin-file.group") },
        { name: t("server.plugin-file.id"), value: (r) => r.item.id, show: (r) => code(r.item.id) },
        { name: t("server.plugin-file.group"), value: (r) => (r.kind === "link" ? groupName(r.item.group) : "") },
        { name: t("server.plugin-file.order"), value: (r) => r.item.order, number: true },
      ],
      actions: (r) => [
        button(t("server.plugin-file.edit"), r.edit, { about: r.item.name }),
        button(t("server.plugin-file.remove"), r.drop, { about: r.item.name, kind: "danger" }),
      ],
    }),
  );
}
draw();

const result = el("div", { role: "status" });
const make = form({
  fields: [{ name: "name", label: t("server.plugin-file.pluginname"), kind: "code", required: true, pattern: "[a-z0-9][a-z0-9_\\-]*", most: 50, hint: t("server.plugin-file.namehint") }],
  submit: t("server.plugin-file.make"),
  run: async ({ name }) => {
    if (links.length === 0) throw new Error(t("server.plugin-file.nolink"));
    const { data } = await whm("panelkeel_make_plugin_file", { name, groups: JSON.stringify(groups), links: JSON.stringify(links) });
    save(data.file, data.content, "application/gzip");
    say(t("server.plugin-file.made", { file: data.file }));
    result.replaceChildren(
      ...(data.replaces.length > 0 ? [note("warn", el("p", {}, t("server.plugin-file.replaces", { ids: data.replaces.join(", ") })))] : []),
      el("p", {}, t("server.plugin-file.next")),
      code(`/usr/local/cpanel/scripts/install_plugin ${data.file}`),
    );
  },
});

show(
  section(
    t("server.plugin-file.items"),
    {
      about: t("server.plugin-file.itemsabout"),
      actions: [button(t("server.plugin-file.addgroup"), () => editGroup()), button(t("server.plugin-file.addlink"), () => editLink(), { kind: "main" })],
    },
    items,
  ),
  section(t("server.plugin-file.file"), {}, make, result),
);
