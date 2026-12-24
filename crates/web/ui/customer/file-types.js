import { button, code, may, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const PHP = "application/x-httpd-php";
const ending = (e) => `.${e.replace(/^\./, "")}`;

const types = area(async () =>
  table({
    name: t("customer.file-types.own"),
    rows: await uapi("Mime/list_mime", { type: "user" }),
    empty: empty(t("customer.file-types.none")),
    find: t("customer.file-types.find"),
    columns: [
      { name: t("customer.file-types.ending"), value: (r) => r.extension, show: (r) => code(r.extension) },
      { name: t("customer.file-types.type"), value: (r) => r.type, show: (r) => code(r.type), wide: true },
    ],
    actions: (r) => [button(t("customer.file-types.delete"), () => removeType(r.type), { about: r.type, kind: "danger" })],
  }));

const server = area(async () =>
  table({
    name: t("customer.file-types.server"),
    rows: await uapi("Mime/list_mime", { type: "system" }),
    empty: empty(t("customer.file-types.noserver")),
    find: t("customer.file-types.findserver"),
    columns: [
      { name: t("customer.file-types.type"), value: (r) => r.type, show: (r) => code(r.type), wide: true },
      { name: t("customer.file-types.endings"), value: (r) => r.extension, show: (r) => code(r.extension) },
    ],
  }, memory()));

const php = area(async () => {
  const [mine, always] = await Promise.all(["user", "system"].map((type) => uapi("Mime/list_handlers", { type })));
  return table({
    name: t("customer.file-types.php"),
    rows: [...always, ...mine],
    empty: empty(t("customer.file-types.nophp")),
    columns: [
      { name: t("customer.file-types.ending"), value: (r) => r.extension, show: (r) => code(r.extension) },
      { name: t("customer.file-types.from"), value: (r) => t(r.origin === "user" ? "customer.file-types.you" : "customer.file-types.always") },
    ],
    actions: (r) => (r.origin === "user" ? [button(t("customer.file-types.stop"), () => stop(r.extension), { about: r.extension, kind: "danger" })] : []),
  });
});

function addType() {
  ask({
    title: t("customer.file-types.add"),
    text: t("customer.file-types.addtext"),
    fields: [
      { name: "extension", label: t("customer.file-types.ending"), kind: "code", required: true, example: ".geojson" },
      { name: "type", label: t("customer.file-types.type"), kind: "code", required: true, example: "application/geo+json" },
    ],
    submit: t("customer.file-types.add"),
    run: async (v) => {
      await uapi("Mime/add_mime", v);
      say(t("customer.file-types.added", { ending: ending(v.extension), type: v.type }));
      return types.reload;
    },
  });
}

function removeType(type) {
  ask({
    title: t("customer.file-types.deletetitle", { type }),
    text: t("customer.file-types.deletetext"),
    submit: t("customer.file-types.delete"),
    danger: true,
    run: async () => {
      await uapi("Mime/delete_mime", { type });
      say(t("customer.file-types.deleted", { type }));
      return types.reload;
    },
  });
}

function addPhp() {
  ask({
    title: t("customer.file-types.addphp"),
    text: t("customer.file-types.addphptext"),
    fields: [{ name: "extension", label: t("customer.file-types.ending"), kind: "code", required: true, example: ".html" }],
    submit: t("customer.file-types.addphp"),
    run: async (v) => {
      await uapi("Mime/add_handler", { ...v, handler: PHP });
      say(t("customer.file-types.addedphp", { ending: ending(v.extension) }));
      return php.reload;
    },
  });
}

function stop(extension) {
  ask({
    title: t("customer.file-types.stoptitle", { ending: extension }),
    text: t("customer.file-types.stoptext"),
    submit: t("customer.file-types.stop"),
    danger: true,
    run: async () => {
      await uapi("Mime/delete_handler", { extension });
      say(t("customer.file-types.stopped", { ending: extension }));
      return php.reload;
    },
  });
}

show(
  may("mime") && section(t("customer.file-types.own"), { about: t("customer.file-types.ownabout"), actions: button(t("customer.file-types.add"), addType, { kind: "main" }) }, types),
  may("handlers") && section(t("customer.file-types.php"), { about: t("customer.file-types.phpabout"), actions: button(t("customer.file-types.addphp"), addPhp) }, php),
  may("mime") && section(t("customer.file-types.server"), { about: t("customer.file-types.serverabout") }, server),
);
