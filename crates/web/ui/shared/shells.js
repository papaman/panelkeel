// The shells that an account can have, with what each one means.
import { may, t } from "../kit/dom.js";

export const SHELLS = [
  ["/usr/sbin/nologin", t("server.account.noshell")],
  ["/usr/libexec/panelkeel/jailshell", t("server.account.restrictedshell")],
  ["/bin/bash", t("server.account.fullshell")],
];

/** Only an administrator gives the full one. An account that has it can keep it. */
export const shellOptions = (now) => SHELLS.filter(([path]) => may("all") || path !== "/bin/bash" || path === now);
