import { button, el, t, timeOf } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const links = area(async () => {
  const [rows, providers] = await Promise.all([
    uapi("ExternalAuthentication/get_authn_links"),
    uapi("ExternalAuthentication/configured_modules"),
  ]);
  const name = (id) => providers.find((p) => p.provider_name === id)?.display_name ?? id;
  const connect = providers.map((p) =>
    el("a", { class: "button", href: `/openid_connect/${p.provider_name}?connect=1` }, t("customer.connected-sign-ins.connect", { name: p.display_name })));
  return [
    connect.length > 0 ? el("div", { class: "row" }, connect) : el("p", {}, t("customer.connected-sign-ins.noproviders")),
    table(
      {
        name: t("customer.connected-sign-ins.links"),
        rows,
        empty: empty(t("customer.connected-sign-ins.none")),
        columns: [
          { name: t("customer.connected-sign-ins.provider"), value: (l) => name(l.provider_id) },
          { name: t("customer.connected-sign-ins.person"), value: (l) => l.preferred_username },
          { name: t("customer.connected-sign-ins.since"), value: (l) => l.link_time, show: (l) => timeOf(l.link_time) },
        ],
        actions: (l) => [button(t("customer.connected-sign-ins.remove"), () => remove(l, name(l.provider_id)), { about: l.preferred_username, kind: "danger" })],
      },
      view,
    ),
  ];
});

function remove(l, provider) {
  ask({
    title: t("customer.connected-sign-ins.removetitle", { name: l.preferred_username, provider }),
    text: t("customer.connected-sign-ins.removetext", { provider }),
    submit: t("customer.connected-sign-ins.remove"),
    danger: true,
    run: async () => {
      const { provider_id: id, subject_unique_identifier } = l;
      await uapi("ExternalAuthentication/remove_authn_link", { provider: id, subject_unique_identifier });
      say(t("customer.connected-sign-ins.removed", { provider }));
      return links.reload;
    },
  });
}

show(section(t("customer.connected-sign-ins.links"), { about: t("customer.connected-sign-ins.linksabout") }, links));
