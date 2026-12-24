import { button, bytes, number, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { bar, gauge, measures } from "../kit/gauge.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox } from "../shared/mail.js";
import { folderName, space } from "../shared/mailbox.js";

const view = memory({ sort: 2, down: true });
/** What the server understands as a search among messages. */
const WHICH = [
  ["savedbefore 365d", t("webmail.disk-usage.year")],
  ["savedbefore 30d", t("webmail.disk-usage.month")],
  ["larger 1M", t("webmail.disk-usage.large")],
  ["seen", t("webmail.disk-usage.seen")],
  ["all", t("webmail.disk-usage.all")],
];

const all = area(async () => {
  const [folders, used] = await Promise.all([uapi("Mailboxes/get_mailbox_status_list", { account: mailbox }), space()]);
  const most = Math.max(1, ...folders.map((f) => f.vsize));
  return [
    measures(gauge(t("webmail.disk-usage.used"), used.used, used.most, bytes)),
    table(
      {
        name: t("webmail.disk-usage.folders"),
        rows: folders,
        empty: empty(t("webmail.disk-usage.none")),
        find: t("webmail.disk-usage.find"),
        columns: [
          { name: t("webmail.disk-usage.folder"), value: (f) => folderName(f.mailbox), wide: true },
          { name: t("webmail.disk-usage.messages"), value: (f) => f.messages, show: (f) => number(f.messages), number: true },
          { name: t("webmail.disk-usage.size"), value: (f) => f.vsize, show: (f) => [bytes(f.vsize), bar(f.vsize, most)], number: true },
        ],
        actions: (f) => [f.messages > 0 && button(t("webmail.disk-usage.clean"), () => clean(f), { about: folderName(f.mailbox) })],
      },
      view,
    ),
  ];
});

function clean(f) {
  ask({
    title: t("webmail.disk-usage.cleantitle", { folder: folderName(f.mailbox) }),
    text: t("webmail.disk-usage.cleantext"),
    fields: [{ name: "query", label: t("webmail.disk-usage.which"), kind: "select", options: WHICH }],
    submit: t("webmail.disk-usage.clean"),
    danger: true,
    run: async ({ query }) => {
      await uapi("Mailboxes/expunge_messages_for_mailbox_guid", { account: mailbox, mailbox_guid: f.guid, query });
      say(t("webmail.disk-usage.cleaned"));
      return all.reload;
    },
  });
}

show(all);
