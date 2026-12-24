import { badge, button, code, el, note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { byDomain } from "../shared/domain-choice.js";
import { mailDomains, mailHost, noServer } from "../shared/mail.js";

const ROUTES = [
  ["auto", t("customer.mail-routing.auto")],
  ["local", t("customer.mail-routing.local")],
  ["secondary", t("customer.mail-routing.secondary")],
  ["remote", t("customer.mail-routing.remote")],
];
const word = (route) => ROUTES.find(([r]) => r === route)[1];

show(area(async () => {
  const [host, domains] = await Promise.all([mailHost(), mailDomains()]);
  return [noServer(host), byDomain(domains, (domain) => routing(domain))];
}));

function routing(domain) {
  const view = memory();
  const place = area(async () => {
    const [now] = await uapi("Email/list_mxs", { domain });
    // The server decides by the records, so what it decided is worth saying.
    const decided = now.mxcheck === "auto";
    return [
      section(
        t("customer.mail-routing.route"),
        { about: t("customer.mail-routing.routeabout"), actions: button(t("customer.mail-routing.change"), () => route(now.mxcheck)) },
        el("p", {}, badge("info", word(now.mxcheck)), decided && ` ${t("customer.mail-routing.decided", { route: word(now.detected) })}`),
        now.detected === "remote" && note("info", t("customer.mail-routing.away")),
      ),
      section(
        t("customer.mail-routing.servers"),
        { about: t("customer.mail-routing.serversabout") },
        table(
          {
            name: t("customer.mail-routing.servers"),
            rows: now.entries,
            empty: empty(t("customer.mail-routing.none"), button(t("customer.mail-routing.add"), () => edit(), { kind: "main" })),
            create: button(t("customer.mail-routing.add"), () => edit(), { kind: "main" }),
            columns: [
              { name: t("customer.mail-routing.priority"), value: (r) => r.priority },
              { name: t("customer.mail-routing.server"), value: (r) => r.mx, show: (r) => code(r.mx), wide: true },
            ],
            actions: (r) => [
              button(t("customer.mail-routing.edit"), () => edit(r), { about: r.mx }),
              button(t("customer.mail-routing.delete"), () => remove(r), { about: r.mx, kind: "danger" }),
            ],
          },
          view,
        ),
      ),
    ];
  });

  /** What the server says about the result, such as that no server is left. */
  const told = (answer, text) => {
    const warnings = answer.checkmx.warnings;
    say([text, ...warnings].join(" "), warnings.length ? "info" : "good");
    return place.reload;
  };

  function route(value) {
    ask({
      title: t("customer.mail-routing.routetitle", { domain }),
      text: t("customer.mail-routing.routetext"),
      fields: [{ name: "mxcheck", label: t("customer.mail-routing.route"), kind: "select", options: ROUTES, value }],
      submit: t("customer.mail-routing.save"),
      run: async ({ mxcheck }) => told(await uapi("Email/set_always_accept", { domain, mxcheck }), t("customer.mail-routing.changed", { domain })),
    });
  }

  function edit(old) {
    ask({
      title: old ? t("customer.mail-routing.edittitle", { name: old.mx }) : t("customer.mail-routing.add"),
      fields: [
        { name: "exchanger", label: t("customer.mail-routing.server"), kind: "code", required: true, value: old?.mx, hint: t("customer.mail-routing.serverhint") },
        { name: "priority", label: t("customer.mail-routing.priority"), kind: "number", required: true, min: 0, max: 65535, value: String(old?.priority ?? 10), hint: t("customer.mail-routing.priorityhint") },
      ],
      submit: t(old ? "customer.mail-routing.save" : "customer.mail-routing.add"),
      run: async (v) => {
        const answer = old
          ? await uapi("Email/change_mx", { ...v, domain, oldexchanger: old.mx, oldpriority: old.priority })
          : await uapi("Email/add_mx", { ...v, domain });
        return told(answer, t("customer.mail-routing.changed", { domain }));
      },
    });
  }

  function remove({ mx, priority }) {
    ask({
      title: t("customer.mail-routing.deletetitle", { name: mx }),
      text: t("customer.mail-routing.deletetext"),
      submit: t("customer.mail-routing.delete"),
      danger: true,
      run: async () => told(await uapi("Email/delete_mx", { domain, exchanger: mx, priority }), t("customer.mail-routing.changed", { domain })),
    });
  }

  return place;
}
