import { button, code, el, t } from "../kit/dom.js";
import { uapi, uapiWithNotes } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

const everything = area(async () => {
  const hosts = await uapi("Mysql/get_host_notes");
  const add = button(t("customer.remote-databases.add"), addHost, { kind: "main" });
  return [
    section(
      t("customer.remote-databases.hosts"),
      { about: t("customer.remote-databases.hostsabout"), actions: add },
      table(
        {
          name: t("customer.remote-databases.hosts"),
          rows: Object.entries(hosts).map(([host, note]) => ({ host, note: note ?? "" })),
          empty: empty(t("customer.remote-databases.nohosts")),
          find: t("customer.remote-databases.find"),
          columns: [
            { name: t("customer.remote-databases.host"), value: (h) => h.host, show: (h) => code(h.host) },
            { name: t("customer.remote-databases.note"), value: (h) => h.note, wide: true },
          ],
          actions: (h) => [
            button(t("customer.remote-databases.editnote"), () => editNote(h), { about: h.host }),
            button(t("customer.remote-databases.remove"), () => remove(h.host), { about: h.host, kind: "danger" }),
          ],
        },
        view,
      ),
    ),
    section(
      t("customer.remote-databases.connect"),
      { about: t("customer.remote-databases.connectabout") },
      el("p", {}, t("customer.remote-databases.plain")),
    ),
  ];
});

/** Says what was done, and what the server adds to it. */
const tell = (text, notes) => say([text, ...notes].join(" "), notes.length ? "warn" : "good");

function addHost() {
  ask({
    title: t("customer.remote-databases.add"),
    fields: [
      { name: "host", label: t("customer.remote-databases.host"), kind: "code", required: true, hint: t("customer.remote-databases.hosthint") },
      { name: "note", label: t("customer.remote-databases.note"), hint: t("customer.remote-databases.notehint") },
    ],
    submit: t("customer.remote-databases.add"),
    run: async ({ host, note }) => {
      const { notes } = await uapiWithNotes("Mysql/add_host", { host });
      tell(t("customer.remote-databases.added", { host }), notes);
      // The computer has access by now, whatever becomes of the note.
      if (note) await uapi("Mysql/add_host_note", { host, note }).catch((error) => say(error.message, "bad"));
      return everything.reload;
    },
  });
}

function editNote({ host, note }) {
  ask({
    title: t("customer.remote-databases.notetitle", { host }),
    fields: [{ name: "note", label: t("customer.remote-databases.note"), value: note, required: true }],
    submit: t("customer.remote-databases.save"),
    run: async (v) => {
      await uapi("Mysql/add_host_note", { host, note: v.note });
      say(t("customer.remote-databases.saved", { host }));
      return everything.reload;
    },
  });
}

function remove(host) {
  ask({
    title: t("customer.remote-databases.removetitle", { host }),
    text: t("customer.remote-databases.removetext"),
    submit: t("customer.remote-databases.remove"),
    danger: true,
    run: async () => {
      const { notes } = await uapiWithNotes("Mysql/delete_host", { host });
      tell(t("customer.remote-databases.removed", { host }), notes);
      return everything.reload;
    },
  });
}

show(everything);
