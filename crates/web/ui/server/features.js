import { button, el, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

/** Lists that the panel brings. They can be changed, not deleted. */
const FIXED = ["default", "disabled", "Mail Only"];
const about = { default: t("server.features.default"), disabled: t("server.features.disabled"), "Mail Only": t("server.features.mailonly") };

const view = memory();
const adds = () => button(t("server.features.create"), create, { kind: "main" });
let names;

const list = area(async () => {
  const [features, lists] = await Promise.all([whm("get_feature_names"), whm("get_featurelists")]);
  names = features.data.feature;
  const rows = await Promise.all(
    lists.data.featurelists.map(async (name) => ({ name, on: (await whm("read_featurelist", { featurelist: name })).data.features })),
  );
  const count = (l) => Object.values(l.on).filter(Boolean).length;
  return [
    table(
      {
        name: t("server.features.name"),
        rows,
        empty: empty(t("server.features.none"), adds()),
        find: t("server.features.find"),
        create: adds(),
        columns: [
          { name: t("server.features.list"), value: (l) => l.name, show: (l) => [el("strong", {}, l.name), about[l.name] && el("p", { class: "hint" }, about[l.name])], wide: true },
          { name: t("server.features.on"), value: count, show: (l) => t("customer.home.of", { used: number(count(l)), most: number(names.length) }), number: true },
        ],
        actions: (l) => [
          button(t("server.features.edit"), () => edit(l), { about: l.name }),
          !FIXED.includes(l.name) && button(t("server.features.delete"), () => remove(l.name), { about: l.name, kind: "danger" }),
        ],
      },
      view,
    ),
  ];
});

const boxes = (on) =>
  el(
    "fieldset",
    {},
    el("legend", {}, t("server.features.tools")),
    el("div", { class: "checks" }, names.map((f) => field({ name: `feature:${f.id}`, label: f.name, kind: "checkbox", value: on(f.id) }))),
  );
const settings = (v) => Object.fromEntries(names.map((f) => [f.id, v[`feature:${f.id}`] ? 1 : 0]));

function create() {
  ask({
    title: t("server.features.create"),
    text: t("server.features.createtext"),
    fields: [{ name: "name", label: t("server.features.list"), required: true, most: 64 }, boxes(() => true)],
    submit: t("server.features.create"),
    run: async (v) => {
      const { data } = await whm("create_featurelist", { featurelist: v.name, ...settings(v) });
      say(t("server.features.saved", { name: data.featurelist }));
      return list.reload;
    },
  });
}

function edit(l) {
  ask({
    title: t("server.features.edittitle", { name: l.name }),
    text: about[l.name] ?? t("server.features.edittext"),
    fields: [boxes((id) => Boolean(l.on[id]))],
    submit: t("server.features.save"),
    run: async (v) => {
      await whm("update_featurelist", { featurelist: l.name, ...settings(v) });
      say(t("server.features.saved", { name: l.name }));
      return list.reload;
    },
  });
}

function remove(name) {
  ask({
    title: t("server.features.deletetitle", { name }),
    text: t("server.features.deletetext"),
    submit: t("server.features.delete"),
    danger: true,
    run: async () => {
      await whm("delete_featurelist", { featurelist: name });
      say(t("server.features.deleted", { name }));
      return list.reload;
    },
  });
}

show(list);
