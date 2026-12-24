import { badge, button, code, el, link, many, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ sort: 2, down: true });
const NAMES = ["nameserver", "nameserver2", "nameserver3", "nameserver4"];

const page = area(async () => {
  const now = (await whm("get_nameserver_config")).data.nameservers;
  return form({
    fields: NAMES.map((name, i) => ({
      name,
      label: t("server.name-servers.number", { number: i + 1 }),
      kind: "code",
      value: now[i],
      // A saved name can be replaced, but no function removes one.
      required: i === 0 || Boolean(now[i]),
      hint: i === 0 ? t("server.name-servers.hint") : undefined,
    })),
    submit: t("server.name-servers.save"),
    run: async (v) => {
      say((await whm("update_nameservers_config", v)).reason);
      await Promise.all([page.reload(), report.reload()]);
    },
  });
});

/** The names that the zones here give, which are not always the ones above: resellers and customers choose their own. */
const report = area(async () => {
  const all = (await whm("panelkeel_name_server_report")).data.name_servers;
  return table(
    {
      name: t("server.name-servers.report"),
      rows: all,
      empty: empty(t("server.name-servers.unused")),
      find: t("server.name-servers.find"),
      columns: [
        { name: t("server.name-servers.server"), value: (n) => n.name, show: (n) => [code(n.name), n.configured === 1 && [" ", badge("info", t("server.name-servers.ours"))]].filter(Boolean), wide: true },
        { name: t("server.name-servers.address"), value: (n) => n.address, show: (n) => (n.address ? code(n.address) : badge("warn", t("server.name-servers.unknown"))) },
        { name: t("server.name-servers.zones"), value: (n) => n.zones.length, show: (n) => many("server.name-servers.count", n.zones.length), number: true },
      ],
      actions: (n) => n.zones.length > 0 && button(t("server.name-servers.show"), () => zones(n), { about: n.name }),
    },
    view,
  );
});

const zones = (n) =>
  showDialog({
    title: n.name,
    content: table(
      { name: t("server.name-servers.zones"), rows: n.zones, columns: [{ name: t("server.name-servers.zone"), value: (z) => z, show: (z) => link(z, screenAt("zones", { zone: z })) }] },
      memory(),
    ),
  });

show(
  page,
  section(t("server.name-servers.report"), { about: t("server.name-servers.reportabout") }, report),
  section(t("server.name-servers.program"), {}, el("p", {}, t("server.name-servers.powerdns"), " ", link(t("server.services.name"), screenAt("services")))),
);
