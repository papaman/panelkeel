// Opens a customer's panel without a password, through single sign-on.
import { t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { openTab } from "./open-tab.js";

export const openPanel = (user) =>
  openTab(async (host) => {
    const preferred_domain = host.replace(/^\[|\]$/g, "");
    return (await whm("create_user_session", { user, service: "cpaneld", preferred_domain })).data.url;
  }, t("server.account.opened", { user }));
