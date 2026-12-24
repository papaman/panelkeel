import { badge, button, code, link, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { mailHost, noServer } from "../shared/mail.js";

const view = memory();
const on = (m) => m.enabled === 1;
const state = (m) => t(on(m) ? "customer.unknown-senders.on" : "customer.unknown-senders.off");

const mailboxes = area(async () => {
  const [host, rows] = await Promise.all([mailHost(), uapi("BoxTrapper/list_accounts")]);
  return [
    noServer(host),
    section(
      t("customer.unknown-senders.mailboxes"),
      { about: t("customer.unknown-senders.how") },
      table(
        {
          name: t("customer.unknown-senders.mailboxes"),
          rows,
          find: t("customer.unknown-senders.find"),
          columns: [
            { name: t("customer.unknown-senders.mailbox"), value: (m) => m.account, show: (m) => code(m.account) },
            { name: t("customer.unknown-senders.state"), value: state, show: (m) => badge(on(m) ? "good" : "info", state(m)) },
          ],
          actions: (m) => [
            // Messages that still wait can be read after it was turned off, too.
            link(t("customer.unknown-senders.manage"), screenAt("unknown-mailbox", { mailbox: m.account }), m.account),
            button(t(on(m) ? "customer.unknown-senders.turnoff" : "customer.unknown-senders.turnon"), () => change(m), { about: m.account }),
          ],
        },
        view,
      ),
    ),
  ];
});

async function change(m) {
  try {
    await uapi("BoxTrapper/set_status", { email: m.account, enabled: on(m) ? 0 : 1 });
    say(t(on(m) ? "customer.unknown-senders.nowoff" : "customer.unknown-senders.nowon", { mailbox: m.account }));
  } catch (error) {
    say(error.message, "bad");
  }
  await mailboxes.reload();
}

show(mailboxes);
