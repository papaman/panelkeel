import { badge, button, code, el, facts, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const AREAS = ["home", "mail", "public_html", "public_ftp"];
const view = memory();
const name = (a) => t(`customer.virus-scanner.areas.${a}`);
const boxes = (on) => AREAS.map((a) => ({ name: a, label: name(a), kind: "checkbox", value: on.includes(a) }));
/** The API takes a list with commas, where an empty one means none. An empty text would be left out. */
const chosen = (v) => AREAS.filter((a) => v[a]).join(",") || ",";

const settings = area(async () => {
  const { data } = await whm("panelkeel_virus_settings");
  if (data.installed !== 1) return note("info", el("p", {}, t("server.viruses.missing")), el("p", {}, code("sh deploy/setup/62-viruses.sh force")));
  return [
    section(
      t("server.viruses.state"),
      {},
      facts([[t("server.viruses.scanner"), data.running === 1 ? badge("good", t("server.viruses.runs")) : badge("bad", t("server.viruses.stopped"))]]),
      data.running !== 1 && note("warn", el("p", {}, t("server.viruses.stoppedabout"))),
      form({
        fields: [
          { name: "scan_mail", label: t("server.viruses.mail"), hint: t("server.viruses.mailhint"), kind: "checkbox", value: data.scan_mail === 1 },
          el("h3", {}, t("server.viruses.areas")),
          el("p", { class: "about" }, t("server.viruses.areasabout")),
          ...boxes(data.scan_paths),
        ],
        submit: t("server.viruses.save"),
        run: async (v) => {
          await whm("panelkeel_set_virus_settings", { scan_mail: v.scan_mail ? 1 : 0, scan_paths: chosen(v) });
          say(t("server.viruses.saved"));
          await settings.reload();
        },
      }),
    ),
    section(
      t("server.viruses.own"),
      { about: t("server.viruses.ownabout"), actions: button(t("server.viruses.add"), () => own(data)) },
      table(
        {
          name: t("server.viruses.own"),
          rows: Object.entries(data.accounts).map(([user, areas]) => ({ user, areas })),
          empty: empty(t("server.viruses.none")),
          find: t("server.viruses.find"),
          columns: [
            { name: t("frame.user"), value: (r) => r.user, show: (r) => code(r.user) },
            { name: t("server.viruses.areas"), value: (r) => r.areas.map(name).join(", ") || t("server.viruses.nothing"), wide: true },
          ],
          actions: (r) => [
            button(t("server.viruses.change"), () => own(data, r), { about: r.user }),
            button(t("server.viruses.standard"), () => standard(r.user), { about: r.user }),
          ],
        },
        view,
      ),
    ),
  ];
});

function own(data, row) {
  ask({
    title: row ? t("server.viruses.changetitle", { user: row.user }) : t("server.viruses.add"),
    fields: [!row && { name: "user", label: t("frame.user"), kind: "code", required: true }, ...boxes(row?.areas ?? data.scan_paths)],
    submit: t("server.viruses.save"),
    run: async (v) => {
      await whm("panelkeel_set_scan_paths", { user: row?.user ?? v.user, scan_paths: chosen(v) });
      say(t("server.viruses.saved"));
      return settings.reload;
    },
  });
}

async function standard(user) {
  try {
    await whm("panelkeel_set_scan_paths", { user });
    say(t("server.viruses.nowstandard", { user }));
  } catch (error) {
    say(error.message, "bad");
  }
  await settings.reload();
}

show(settings);
