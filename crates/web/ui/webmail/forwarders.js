import { button, code, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailbox, mailHost, noServer } from "../shared/mail.js";

const view = memory();
const domain = mailbox.split("@")[1];

const all = area(async () => {
  const [host, rows] = await Promise.all([mailHost(), uapi("Email/list_forwarders", { domain })]);
  const add = () => button(t("customer.forwarders.create"), create, { kind: "main" });
  return [
    noServer(host),
    table(
      {
        name: t("customer.forwarders.name"),
        rows,
        empty: empty(t("webmail.forwarders.none"), add()),
        find: t("customer.forwarders.find"),
        create: add(),
        columns: [{ name: t("customer.forwarders.to"), value: (f) => f.forward, show: (f) => code(f.forward), wide: true }],
        actions: (f) => [button(t("customer.forwarders.delete"), () => remove(f), { about: f.forward, kind: "danger" })],
      },
      view,
    ),
  ];
});

function create() {
  ask({
    title: t("customer.forwarders.create"),
    text: t("webmail.forwarders.copy"),
    fields: [{ name: "fwdemail", label: t("customer.forwarders.to"), kind: "code", required: true, hint: t("customer.forwarders.tohint") }],
    submit: t("customer.forwarders.create"),
    run: async ({ fwdemail }) => {
      await uapi("Email/add_forwarder", { domain, email: mailbox, fwdopt: "fwd", fwdemail });
      say(t("customer.forwarders.created", { address: mailbox }));
      return all.reload;
    },
  });
}

function remove({ forward }) {
  ask({
    title: t("webmail.forwarders.deletetitle", { address: forward }),
    text: t("webmail.forwarders.deletetext"),
    submit: t("customer.forwarders.delete"),
    danger: true,
    run: async () => {
      await uapi("Email/delete_forwarder", { address: mailbox, forwarder: forward });
      say(t("customer.forwarders.deleted", { dest: mailbox }));
      return all.reload;
    },
  });
}

show(all);
