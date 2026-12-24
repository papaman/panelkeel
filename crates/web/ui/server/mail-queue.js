import { badge, bytes, code, el, many, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { area, empty, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory({ sort: 0, inAddress: true });

show(
  area(async () => {
    const { records } = (await whm("fetch_mail_queue")).data;
    return [
      table(
        {
          name: t("server.mail-queue.name"),
          rows: records,
          empty: empty(t("server.mail-queue.none")),
          find: t("server.mail-queue.find"),
          filter: {
            label: t("server.mail-queue.state"),
            options: [["", t("server.mail-queue.all")], ["waiting", t("server.mail-queue.waiting")], ["frozen", t("server.mail-queue.frozen")]],
            test: (m, state) => Boolean(m.frozen) === (state === "frozen"),
          },
          columns: [
            { name: t("server.mail-queue.since"), value: (m) => m.time, show: (m) => timeOf(m.time) },
            { name: t("server.mail-queue.from"), value: (m) => `${m.sender} ${m.user ?? ""}`, show: sender, wide: true },
            { name: t("server.mail-queue.to"), value: (m) => m.recipients.join(" "), show: recipients, wide: true },
            { name: t("server.mail-queue.size"), value: (m) => m.size, show: (m) => bytes(m.size), number: true },
            {
              name: t("server.mail-queue.state"),
              value: (m) => t(m.frozen ? "server.mail-queue.frozen" : "server.mail-queue.waiting"),
              show: (m) => [
                m.frozen ? badge("warn", t("server.mail-queue.frozen")) : badge("info", t("server.mail-queue.waiting")),
                el("p", { class: "hint" }, m.msgid),
              ],
            },
          ],
        },
        view,
      ),
    ];
  }),
);

function sender(m) {
  return [
    // Reports about failed deliveries have none, so that nobody answers them.
    m.sender ? code(m.sender) : t("server.mail-queue.report"),
    m.user && el("p", { class: "hint" }, t("server.mail-queue.account", { user: m.user })),
  ];
}

/** A list of hundreds would fill the screen. */
function recipients(m) {
  const more = m.recipients.length - 5;
  return el("ul", { class: "plain" }, m.recipients.slice(0, 5).map((r) => el("li", {}, code(r))), more > 0 && el("li", { class: "hint" }, many("server.mail-queue.more", more)));
}
