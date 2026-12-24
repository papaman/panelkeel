import { badge, button, code, dateOf, el, link, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { askTyped, show as showDialog } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { pemTexts, state, until } from "../shared/certificates.js";

const view = memory({ inAddress: true });
const kinds = {
  key: t("server.stored-certificates.key"),
  csr: t("server.stored-certificates.csr"),
  crt: t("server.stored-certificates.crt"),
};
const kindOf = (i) => kinds[i.type];

const list = area(async () =>
  table(
    {
      name: t("server.stored-certificates.name"),
      rows: (await whm("panelkeel_ssl_items")).data.items,
      empty: empty(t("server.stored-certificates.none")),
      find: t("server.stored-certificates.find"),
      filter: {
        label: t("server.stored-certificates.kind"),
        options: [["", t("server.stored-certificates.all")], ...Object.entries(kinds)],
        test: (i, type) => i.type === type,
      },
      columns: [
        { name: t("certificates.name"), value: (i) => `${i.friendly_name} ${i.id}`, show: (i) => i.friendly_name || code(i.id), wide: true },
        { name: t("server.stored-certificates.owner"), value: (i) => i.user, show: (i) => (i.user === "root" ? t("server.stored-certificates.server") : link(i.user, screenAt("account", { user: i.user }))) },
        { name: t("server.stored-certificates.kind"), value: kindOf },
        { name: t("certificates.covers"), value: (i) => i.domains.join(" "), show: (i) => el("ul", { class: "plain" }, i.domains.map((d) => el("li", {}, code(d)))) },
        { name: t("server.stored-certificates.created"), value: (i) => i.created, show: (i) => dateOf(i.created) },
        {
          name: t("certificates.state"),
          value: (i) => [i.type === "crt" && state(i).textContent, i.in_use && t("certificates.inuse")].filter(Boolean).join(" "),
          show: (i) => el("div", { class: "row" }, i.type === "crt" && [state(i), el("span", {}, t("certificates.until"), " ", until(i))], i.in_use ? badge("info", t("certificates.inuse")) : null),
        },
      ],
      actions: (i) => [
        button(t("server.stored-certificates.show"), () => look(i), { about: about(i) }),
        button(t("server.stored-certificates.delete"), () => remove(i), { about: about(i), kind: "danger" }),
      ],
    },
    view,
  ),
);

const about = (i) => `${kindOf(i)} ${i.friendly_name || i.id}`;
const which = ({ user, type, id }) => ({ user, type, id });

async function look(i) {
  try {
    const { text, explained } = (await whm("panelkeel_show_ssl_item", which(i))).data;
    showDialog({
      title: i.friendly_name || i.id,
      content: [
        pemTexts([[kindOf(i), text, i.type === "key" && t("server.stored-certificates.secret")]]),
        explained && el("details", {}, el("summary", {}, t("server.stored-certificates.details")), el("pre", { tabindex: "0", "aria-label": t("server.stored-certificates.details") }, explained)),
      ],
    });
  } catch (error) {
    say(error.message, "bad");
  }
}

function remove(i) {
  const word = i.friendly_name || i.id;
  askTyped({
    title: t("server.stored-certificates.deletetitle"),
    text: [t("server.stored-certificates.deletetext", { kind: kindOf(i), user: i.user }), i.in_use ? t("server.stored-certificates.deleteused") : ""],
    word,
    submit: t("server.stored-certificates.delete"),
    run: async () => {
      await whm("panelkeel_delete_ssl_item", which(i));
      say(t("server.stored-certificates.deleted", { name: word }));
      return list.reload;
    },
  });
}

show(list);
