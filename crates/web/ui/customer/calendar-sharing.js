import { button, code, el, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox } from "../shared/mail.js";

const view = memory();
const right = (only) => t(only ? "customer.calendar-sharing.read" : "customer.calendar-sharing.write");
/** Pairs of a user and their calendars. In webmail only the own ones. */
let users = [];
/** With whom somebody could share. */
let others = [];

/** One collection has one module, and everything of a user at once has the other. */
const place = (s) => (s.calendar ? "CPDAVD" : "CCS");
const names = (s) => ({ delegator: s.delegator, delegatee: s.delegatee, calendar: s.calendar });

const everything = area(async () => {
  const [one, all, own] = await Promise.all([uapi("CPDAVD/list_delegates"), uapi("CCS/list_delegates"), uapi("CPDAVD/list_users")]);
  users = own.flatMap((u) => Object.entries(u));
  others = mailbox ? Object.keys(await uapi("CCS/list_users")) : users.map(([login]) => login);
  const rows = [
    ...one.map((s) => ({ ...s, only: s.readonly === 1, title: s.calname })),
    ...all.map((s) => ({ ...s, only: s.read_only === 1, title: t("customer.calendar-sharing.everything") })),
  ];
  const more = others.length > 1 && button(t("customer.calendar-sharing.add"), mailbox ? () => add(mailbox) : choose, { kind: "main" });
  return section(
    t("customer.calendar-sharing.list"),
    { about: t(mailbox ? "webmail.calendar-sharing.explain" : "customer.calendar-sharing.explain"), actions: more },
    table(
      {
        name: t("customer.calendar-sharing.list"),
        rows,
        empty: empty(t(others.length > 1 ? "customer.calendar-sharing.none" : "customer.calendar-sharing.alone")),
        find: t("customer.calendar-sharing.find"),
        columns: [
          { name: t("customer.calendar-sharing.what"), value: (s) => s.title, wide: true },
          { name: t("customer.calendar-sharing.from"), value: (s) => s.delegator, show: (s) => code(s.delegator) },
          { name: t("customer.calendar-sharing.to"), value: (s) => s.delegatee, show: (s) => code(s.delegatee) },
          { name: t("customer.calendar-sharing.right"), value: (s) => right(s.only) },
        ],
        actions: (s) => {
          const about = `${s.title}, ${s.delegatee}`;
          return [
            // What somebody else shares, only they can open further.
            (!mailbox || s.delegator === mailbox) && button(t(s.only ? "customer.calendar-sharing.letwrite" : "customer.calendar-sharing.letread"), () => change(s), { about }),
            button(t("customer.calendar-sharing.stop"), () => stop(s), { about, kind: "danger" }),
          ];
        },
      },
      view,
    ),
  );
});

/** First whose, because the list of calendars depends on it. */
function choose() {
  ask({
    title: t("customer.calendar-sharing.add"),
    fields: [{ name: "from", label: t("customer.calendar-sharing.whose"), kind: "select", options: users.map(([login]) => login) }],
    submit: t("customer.calendar-sharing.next"),
    run: async ({ from }) => () => add(from),
  });
}

function add(from) {
  const own = Object.entries(users.find(([login]) => login === from)[1]);
  ask({
    title: t("customer.calendar-sharing.addtitle", { user: from }),
    fields: [
      { name: "calendar", label: t("customer.calendar-sharing.what"), kind: "select", options: [...own.map(([path, c]) => [path, c.displayname]), ["", t("customer.calendar-sharing.everything")]] },
      { name: "to", label: t("customer.calendar-sharing.to"), kind: "select", options: others.filter((l) => l !== from) },
      { name: "readonly", label: t("customer.calendar-sharing.right"), kind: "select", options: [["1", right(true)], ["0", right(false)]] },
    ],
    submit: t("customer.calendar-sharing.add"),
    run: async (v) => {
      const s = { delegator: from, delegatee: v.to, calendar: v.calendar };
      await uapi(`${place(s)}/add_delegate`, { ...names(s), readonly: v.readonly });
      say(t("customer.calendar-sharing.added", { user: v.to }));
      return everything.reload;
    },
  });
}

async function change(s) {
  try {
    await uapi(`${place(s)}/update_delegate`, { ...names(s), readonly: s.only ? 0 : 1 });
    say(t("customer.calendar-sharing.saved"));
  } catch (error) {
    say(error.message, "bad");
  }
  await everything.reload();
}

function stop(s) {
  ask({
    title: t("customer.calendar-sharing.stoptitle"),
    text: el("p", {}, t("customer.calendar-sharing.stoptext", { user: s.delegatee, name: s.title })),
    submit: t("customer.calendar-sharing.stop"),
    danger: true,
    run: async () => {
      await uapi(`${place(s)}/remove_delegate`, names(s));
      say(t("customer.calendar-sharing.stopped"));
      return everything.reload;
    },
  });
}

show(everything);
