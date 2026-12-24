import { bytes, code, dateOf, facts, may, number, t } from "../kit/dom.js";
import { screenAt, uapi } from "../kit/api.js";
import { gauge, measure, measures } from "../kit/gauge.js";
import { attention, beside, searchTools } from "../kit/overview.js";
import { area, show } from "../kit/screen.js";
import { daysLeft, state } from "../shared/certificates.js";

searchTools();

/** One missing service, such as the database server, must not hide the rest. */
const or = (call, other) => call.catch((error) => (error.name === "Error" ? other : Promise.reject(error)));

show(
  area(async () => {
    const wanted = ["user", "domain", "home", "ip", "plan", "created", "contact_email", "maximum_databases"];
    const [account, usage, databases, sites] = await Promise.all([
      uapi("Variables/get_user_information", { name: wanted }),
      uapi("ResourceUsage/get_usages"),
      may("mysql") && or(uapi("Mysql/list_databases"), null),
      or(uapi("SSL/installed_hosts"), null),
    ]);
    const disk = usage.find((u) => u.id === "disk_usage");
    const most = account.maximum_databases;
    const site = sites?.find((s) => s.servername === account.domain);
    const days = site && daysLeft(site.certificate);
    // Only where the customer can do something about it.
    const tools = may("sslinstall", "autossl");
    const certificates = screenAt("certificates");
    const place = t("customer.certificates.name");
    beside(
      t("customer.home.account"),
      facts([
        [t("frame.user"), account.user],
        [t("customer.home.package"), account.plan],
        [t("customer.home.ip"), code(account.ip)],
        [t("customer.home.folder"), code(`${account.home}/public_html`)],
        account.contact_email && [t("customer.home.contact"), account.contact_email],
        [t("customer.home.created"), dateOf(account.created)],
      ]),
    );
    return [
      attention(t("customer.home.attention"), [
        tools && sites && !site && [t("customer.home.nohttps"), place, certificates],
        tools && site?.certificate.is_self_signed && [t("customer.home.selfsigned"), place, certificates],
        tools && site && !site.certificate.is_self_signed && days < 0 && [t("customer.home.expired"), place, certificates],
      ]),
      measures(
        disk && gauge(t("customer.home.disk"), disk.usage, disk.maximum || null, bytes),
        may("mysql") && (databases
          ? gauge(t("customer.home.databases"), databases.length, most === "unlimited" || most === null ? null : Number(most), number)
          : measure(t("customer.home.databases"), t("kit.unavailable"))),
        site && measure(t("customer.home.certificate"), dateOf(site.certificate.not_after), state(site.certificate)),
      ),
    ];
  }),
);
