// Opens a place that needs a session of its own, without a password.
import { t } from "../kit/dom.js";
import { say } from "../kit/screen.js";

/** `ask` asks the server for the address. */
export async function openTab(ask, opened) {
  // Opened during the click, because browsers block windows that come later.
  const tab = window.open("", "_blank");
  if (!tab) return say(t("kit.blocked"), "bad");
  tab.opener = null;
  try {
    // The name in the address bar, because the server's own name may not lead here.
    tab.location.replace(await ask(location.hostname));
    say(opened);
  } catch (error) {
    tab.close();
    say(error.message, "bad");
  }
}
