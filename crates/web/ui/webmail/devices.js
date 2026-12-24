import { code, el, facts, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { mailbox } from "../shared/mail.js";

show(
  area(async () => {
    const s = await uapi("Email/get_client_settings", { account: mailbox });
    if (!s.inbox_host) throw new Error(t("email.noserver"));
    const secure = (port) => [code(port), ` ${t("customer.mailboxes.tls")}`];
    return [
      section(
        t("webmail.devices.settings"),
        { about: t("customer.mailboxes.connecthint") },
        facts([
          [t("frame.user"), code(s.inbox_username)],
          [t("kit.password"), t("webmail.devices.password")],
          [t("customer.mailboxes.server"), code(s.inbox_host)],
          [t("customer.mailboxes.imap"), secure(s.inbox_port)],
          [t("customer.mailboxes.pop"), secure(995)],
          [t("customer.mailboxes.smtp"), secure(s.smtp_port)],
        ]),
      ),
      section(
        t("webmail.devices.steps"),
        {},
        el("ol", {}, [t("webmail.devices.step.add"), t("webmail.devices.step.type"), t("webmail.devices.step.check")].map((step) => el("li", {}, step))),
      ),
      section(
        t("webmail.devices.send"),
        { about: t("webmail.devices.sendabout") },
        form({
          fields: [{ name: "to", label: t("customer.mailboxes.sendto"), kind: "email", required: true }],
          submit: t("customer.mailboxes.send"),
          kind: "",
          run: async ({ to }) => {
            await uapi("Email/dispatch_client_settings", { account: mailbox, to });
            say(t("customer.mailboxes.sent", { to }));
          },
        }),
      ),
    ];
  }),
);
