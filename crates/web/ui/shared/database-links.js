// Links that open a database in its web tool, in a tab of its own.
import { el, hidden, may, t } from "../kit/dom.js";
import { base } from "../kit/api.js";

/** `engine` is mysql or postgresql. An administrator also names the account. Nothing if the customer lacks the tool. */
export function openLinks(engine, db, account) {
  if (engine === "mysql" && !may("phpmyadmin")) return null;
  const tool = engine === "mysql" ? "phpMyAdmin" : "adminer";
  const one = (text, page) => {
    const query = new URLSearchParams({ db, ...(page && { page }), ...(account && { account }) });
    const address = `${base}/3rdparty/${tool}/index.php?${query}`;
    return el("a", { href: address, target: "_blank", rel: "noopener" }, text, hidden(` ${db}, ${t("dblinks.tab")}`));
  };
  return el(
    "div",
    { class: "row" },
    one(t("dblinks.open")),
    one(t("dblinks.import"), "import"),
    one(t("dblinks.export"), "export"),
  );
}
