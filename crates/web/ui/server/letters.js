import { badge, el, many, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const result = el("div", { class: "area", tabindex: "-1" });

const list = (readers, sent) => table({
  name: t("server.letters.readers"),
  rows: readers,
  empty: t("server.letters.nobody"),
  columns: [
    { name: t("server.accounts.user"), value: (r) => r.user },
    { name: t("server.letters.address"), value: (r) => r.address, show: (r) => r.address || badge("warn", t("server.letters.noaddress")), wide: true },
    sent && {
      name: t("server.accounts.state"),
      value: (r) => t(r.sent ? "server.letters.sent" : "server.letters.notsent"),
      show: (r) => badge(r.sent ? "good" : "bad", t(r.sent ? "server.letters.sent" : "server.letters.notsent")),
    },
  ].filter(Boolean),
}, memory());

/** Nothing leaves the server before the names were seen. */
async function review(letter) {
  const { readers } = (await whm("panelkeel_write_to", letter)).data;
  const reached = readers.filter((r) => r.address).length;
  if (!reached) throw new Error(t("server.letters.nobody"));
  ask({
    title: many("server.letters.title", reached),
    text: [t("server.letters.once"), el("div", {}, list(readers, false))],
    submit: t("server.letters.send"),
    run: async () => {
      const done = (await whm("panelkeel_write_to", { ...letter, send: 1 })).data.readers;
      say(many("server.letters.done", done.filter((r) => r.sent).length));
      result.replaceChildren(section(t("server.letters.readers"), { about: t("server.letters.readersabout") }, list(done, true)));
      return () => result.focus();
    },
  });
}

show(
  form({
    fields: [
      { name: "to", label: t("server.letters.to"), kind: "select", options: [["all", t("server.letters.all")], ["own", t("server.letters.own")], ["resellers", t("server.letters.resellers")]] },
      { name: "sender_name", label: t("server.letters.sendername"), most: 100 },
      { name: "sender", label: t("server.letters.sender"), kind: "email", required: true, hint: t("server.letters.senderhint") },
      { name: "subject", label: t("server.letters.subject"), required: true, most: 200 },
      { name: "text", label: t("server.letters.text"), kind: "textarea", rows: 12, required: true },
    ],
    submit: t("server.letters.review"),
    run: review,
  }),
  result,
);
