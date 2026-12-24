import { button, code, link, number, t, timeOf } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { addressFields, mailbox, mailDomains, mailHost, noServer, typed } from "../shared/mail.js";

const view = memory();
let domains;

const all = area(async () => {
  let host, lists;
  [host, domains, lists] = await Promise.all([mailHost(), mailDomains(), uapi("PanelKeelLists/list_lists")]);
  // In webmail, these are the lists that the account handed over.
  const add = () => !mailbox && button(t("customer.mailing-lists.create"), create, { kind: "main" });
  return [
    noServer(host),
    section(
      t("customer.mailing-lists.name"),
      { about: t(mailbox ? "webmail.mailing-lists.listabout" : "customer.mailing-lists.listabout") },
      table(
        {
          name: t("customer.mailing-lists.name"),
          rows: lists,
          empty: empty(t("customer.mailing-lists.none"), add()),
          find: t("customer.mailing-lists.find"),
          create: add(),
          columns: [
            { name: t("email.address"), value: (l) => l.list, show: (l) => (l.settings ? link(l.list, screenAt("mailing-list", { list: l.list })) : code(l.list)) },
            { name: t("customer.mailing-lists.title"), value: (l) => l.settings?.title ?? t("customer.mailing-lists.lost"), wide: true },
            { name: t("customer.mailing-lists.members"), value: (l) => l.members, show: (l) => number(l.members), number: true },
            { name: t("customer.mailing-lists.last"), value: (l) => l.last_post ?? 0, show: (l) => (l.last_post ? timeOf(l.last_post) : t("customer.mailing-lists.never")) },
          ],
          actions: mailbox ? undefined : (l) => [button(t("customer.mailing-lists.delete"), () => remove(l), { about: l.list, kind: "danger" })],
        },
        view,
      ),
    ),
  ];
});

function create() {
  ask({
    title: t("customer.mailing-lists.create"),
    fields: [
      ...addressFields(domains, t("email.address")),
      { name: "title", label: t("customer.mailing-lists.title"), most: 100, required: true },
      {
        name: "kind",
        label: t("customer.mailing-lists.kind"),
        kind: "select",
        options: [
          ["news", t("customer.mailing-lists.news")],
          ["group", t("customer.mailing-lists.group")],
          ["open", t("customer.mailing-lists.open")],
        ],
        hint: t("customer.mailing-lists.kindhint"),
      },
    ],
    submit: t("customer.mailing-lists.create"),
    run: async (v) => {
      const kinds = {
        news: { members_posts: "hold", others_posts: "hold", joins: "confirm", advertised: 1 },
        group: { members_posts: "accept", others_posts: "hold", joins: "both", advertised: 0 },
        open: { members_posts: "accept", others_posts: "hold", joins: "confirm", advertised: 1 },
      };
      await uapi("PanelKeelLists/create_list", { list: typed(v), title: v.title, ...kinds[v.kind] });
      location.assign(screenAt("mailing-list", { list: typed(v).toLowerCase() }));
    },
  });
}

function remove({ list }) {
  askTyped({
    title: t("customer.mailing-lists.deletetitle", { list }),
    text: t("customer.mailing-lists.deletetext"),
    word: list,
    submit: t("customer.mailing-lists.delete"),
    run: async () => {
      await uapi("Email/delete_list", { list });
      say(t("customer.mailing-lists.deleted", { list }));
      return all.reload;
    },
  });
}

show(all);
