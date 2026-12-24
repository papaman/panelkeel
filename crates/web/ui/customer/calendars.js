import { button, code, el, facts, link, may, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox } from "../shared/mail.js";

const kinds = { VCALENDAR: "calendar", VTODO: "tasks", VADDRESSBOOK: "addressbook" };
const names = { calendar: t("customer.calendars.calendar"), tasks: t("customer.calendars.tasks"), addressbook: t("customer.calendars.addressbook") };
const view = memory();
let logins = [];

const everything = area(async () => {
  const [all, common] = await Promise.all([uapi("CPDAVD/list_users"), uapi("DAV/has_shared_global_addressbook")]);
  const users = all.flatMap((u) => Object.entries(u));
  // The owner's own login, the only one without a domain, is offered first.
  logins = users.map(([login]) => login).sort((a, b) => a.includes("@") - b.includes("@"));
  const rows = users.flatMap(([login, own]) => Object.entries(own).map(([path, c]) => ({ login, path, ...c, kind: kinds[c.type] })));
  return [
    section(
      t("customer.calendars.list"),
      { about: t(mailbox ? "webmail.calendars.explain" : "customer.calendars.explain"), actions: [(!mailbox || may("shared-calendars")) && link(t("customer.calendars.share"), screenAt("calendar-sharing")), button(t("customer.calendars.add"), add, { kind: "main" })] },
      table(
        {
          name: t("customer.calendars.list"),
          rows,
          empty: t("customer.calendars.none"),
          find: t("customer.calendars.find"),
          columns: [
            { name: t("customer.calendars.title"), value: (c) => `${c.displayname} ${c.description}`, sort: (c) => c.displayname, show: (c) => [c.displayname, c.description && el("p", { class: "hint" }, c.description)], wide: true },
            { name: t("customer.calendars.kind"), value: (c) => names[c.kind] },
            !mailbox && { name: t("customer.calendars.user"), value: (c) => c.login, show: (c) => code(c.login) },
          ].filter(Boolean),
          actions: (c) => [
            button(t("customer.calendars.address"), () => address(c), { about: c.displayname }),
            button(t("customer.calendars.change"), () => change(c), { about: c.displayname }),
            !c.protected && button(t("customer.calendars.delete"), () => remove(c), { about: c.displayname, kind: "danger" }),
          ],
        },
        view,
      ),
    ),
    section(
      t("customer.calendars.connect"),
      { about: t("customer.calendars.connectabout") },
      facts([
        [t("customer.calendars.server"), code(`https://${location.hostname}:2080`)],
        [t("customer.calendars.name1"), t(mailbox ? "webmail.calendars.namehint" : "customer.calendars.namehint")],
      ]),
    ),
    // The address book of the account's main user, who decides about it.
    !mailbox && section(
      t("customer.calendars.common"),
      { about: t("customer.calendars.commonabout"), actions: button(t(common.shared ? "customer.calendars.commonoff" : "customer.calendars.commonon"), () => setCommon(!common.shared)) },
      el("p", {}, t(common.shared ? "customer.calendars.commonison" : "customer.calendars.commonisoff")),
    ),
  ];
});

const place = (c) => `/${c.kind === "addressbook" ? "addressbooks" : "calendars"}/${c.login}/${c.path}`;
const at = (c) => ({ account: c.login, collection_type: c.kind, path: place(c) });
const title = (value) => ({ name: "name", label: t("customer.calendars.title"), required: true, value });
const about = (value) => ({ name: "description", label: t("customer.calendars.description"), value });
const color = (value) => ({ name: "calendar-color", label: t("customer.calendars.color"), kind: "color", required: true, value });

function address(c) {
  const url = `https://${location.hostname}:2080${place(c)}/`;
  ask({
    title: t("customer.calendars.addresstitle", { name: c.displayname }),
    text: [t("customer.calendars.addresstext"), el("p", {}, code(url))],
    submit: t("kit.copy"),
    run: async () => {
      await navigator.clipboard.writeText(url);
      say(t("kit.copied"));
    },
  });
}

function add() {
  ask({
    title: t("customer.calendars.add"),
    fields: [
      { name: "account", label: t("customer.calendars.user"), kind: "select", options: logins },
      { name: "collection_type", label: t("customer.calendars.kind"), kind: "select", options: Object.entries(names) },
      title(), about(), { ...color("#3366cc"), hint: t("customer.calendars.colorhint") },
    ],
    submit: t("customer.calendars.add"),
    run: async (v) => {
      if (v.collection_type === "addressbook") delete v["calendar-color"];
      await uapi("CPDAVD/manage_collection", { ...v, action: "create" });
      say(t("customer.calendars.added", { name: v.name }));
      return everything.reload;
    },
  });
}

function change(c) {
  // A program can give a color with transparency, which the field cannot show.
  const now = /^#[0-9a-f]{6}/i.exec(c["calendar-color"] ?? "")?.[0] ?? "#3366cc";
  ask({
    title: t("customer.calendars.changetitle", { name: c.displayname }),
    fields: [title(c.displayname), about(c.description), c.kind !== "addressbook" && color(now)],
    submit: t("customer.calendars.save"),
    run: async (v) => {
      if (v["calendar-color"] === now) delete v["calendar-color"];
      await uapi("CPDAVD/manage_collection", { ...at(c), ...v, action: "update" }, { empty: true });
      say(t("customer.calendars.saved", { name: v.name }));
      return everything.reload;
    },
  });
}

function remove(c) {
  ask({
    title: t("customer.calendars.deletetitle", { name: c.displayname }),
    text: t("customer.calendars.deletetext"),
    submit: t("customer.calendars.delete"),
    danger: true,
    run: async () => {
      await uapi("CPDAVD/manage_collection", { ...at(c), action: "delete" });
      say(t("customer.calendars.deleted", { name: c.displayname }));
      return everything.reload;
    },
  });
}

async function setCommon(on) {
  try {
    await uapi(on ? "DAV/enable_shared_global_addressbook" : "DAV/disable_shared_global_addressbook");
    say(t(on ? "customer.calendars.commonison" : "customer.calendars.commonisoff"));
  } catch (error) {
    say(error.message, "bad");
  }
  await everything.reload();
}

show(everything);
