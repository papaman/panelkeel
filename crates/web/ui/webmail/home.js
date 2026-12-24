import { bytes, code, el, facts, t } from "../kit/dom.js";
import { base, screenAt, uapi } from "../kit/api.js";
import { gauge, measure, measures } from "../kit/gauge.js";
import { attention, beside, searchTools } from "../kit/overview.js";
import { area, show } from "../kit/screen.js";
import { space } from "../shared/mailbox.js";

searchTools();

show(
  area(async () => {
    // Without a mail server the rest is still worth showing.
    const [me, apps, used] = await Promise.all([
      uapi("PanelKeelWebmail/get_profile"),
      uapi("WebmailApps/list_webmail_apps"),
      space().catch((error) => (error.name === "Error" ? null : Promise.reject(error))),
    ]);
    const own = me.login.includes("@");
    beside(
      t("webmail.home.facts"),
      facts([
        [t("email.address"), code(me.address)],
        me.host && [t("customer.mailboxes.server"), code(me.host)],
        [t("webmail.home.folder"), code(me.folder)],
        // Address books and calendars go by it.
        [t("webmail.home.uuid"), code(me.uuid)],
        own && [t("webmail.home.twofactor"), t(me.two_factor ? "kit.yes" : "kit.no")],
      ]),
    );
    return [
      el("div", { class: "row" }, apps.length > 0 ? el("a", { class: "button main", href: `${base}/` }, t("webmail.home.open")) : t("webmail.home.noprogram")),
      own && attention(t("customer.home.attention"), [
        me.contacts.length === 0 && [t("webmail.home.nocontact"), t("webmail.contacts.name"), screenAt("contacts")],
      ]),
      measures(used ? gauge(t("webmail.disk-usage.used"), used.used, used.most, bytes) : measure(t("webmail.disk-usage.used"), t("kit.unavailable"))),
    ];
  }),
);
