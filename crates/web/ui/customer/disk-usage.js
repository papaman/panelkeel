import { bytes, el, facts, link, may, note, t } from "../kit/dom.js";
import { screenAt, uapi, uapiWithNotes } from "../kit/api.js";
import { bar } from "../kit/gauge.js";
import { area, empty, path, query, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const here = query("dir").split("/").filter((p) => p && p !== ".").join("/");
const at = (dir) => screenAt("disk-usage", { dir });
const view = memory({ sort: 1, down: true });

function way() {
  const parts = here ? here.split("/") : [];
  const steps = parts.map((name, i) => [name, at(parts.slice(0, i + 1).join("/"))]);
  return path(t("customer.disk-usage.path"), [[t("customer.disk-usage.home"), at("")], ...steps]);
}

const whole = (f) => f.usage + (f.contained_usage ?? 0);

const folders = area(async () => {
  const [found] = await uapi("DiskUsage/fetchdiskusage", here ? { path: here } : {});
  const inside = found.contents.reduce((sum, f) => sum + whole(f), 0);
  const most = Math.max(1, ...found.contents.map(whole));
  return [
    way(),
    facts([
      [t("customer.disk-usage.all"), bytes(whole(found))],
      [t("customer.disk-usage.files"), bytes(Math.max(0, whole(found) - inside))],
    ]),
    table({
      name: t("customer.disk-usage.folders"),
      rows: found.contents,
      empty: empty(t("customer.disk-usage.none")),
      find: t("customer.disk-usage.find"),
      columns: [
        { name: t("customer.disk-usage.folder"), value: (f) => f.name, show: (f) => (f.contents ? link(f.name, at(here ? `${here}/${f.name}` : f.name)) : f.name), wide: true },
        {
          name: t("customer.disk-usage.size"),
          value: whole,
          show: (f) => (f.traversible ? [bytes(whole(f)), bar(whole(f), most)] : t("customer.disk-usage.closed")),
          number: true,
        },
      ],
    }, view),
    may("filemanager") && el("p", {}, link(t("customer.disk-usage.open"), screenAt("files", { dir: here }))),
  ];
});

const elsewhere = area(async () => {
  const { data: [all], warnings } = await uapiWithNotes("DiskUsage/fetchdiskusagewithextras");
  const amount = (n) => (n === null ? t("customer.disk-usage.unknown") : bytes(n));
  return [
    ...(warnings ?? []).map((w) => note("warn", el("p", {}, w))),
    facts([
      [t("customer.disk-usage.mail"), amount(all.mailaccounts)],
      [t("customer.disk-usage.mysql"), amount(all.mysql)],
      [t("customer.disk-usage.postgresql"), amount(all.pgsql)],
      [t("customer.disk-usage.counted"), amount(all.quotaused)],
      [t("customer.disk-usage.limit"), all.quotalimit === null ? t("kit.nolimit") : bytes(all.quotalimit)],
    ]),
  ];
});

show(
  section(t("customer.disk-usage.folders"), { about: t("customer.disk-usage.foldersabout") }, folders),
  !here && section(t("customer.disk-usage.elsewhere"), { about: t("customer.disk-usage.elsewhereabout") }, elsewhere),
);
