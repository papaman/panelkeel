// Two-factor sign-in of the user who is signed in, for both ports.
import { badge, button, code, el, facts, t } from "../kit/dom.js";
import { ask } from "../kit/dialog.js";
import { copyButton } from "../kit/form.js";
import { picture } from "../kit/qr.js";
import { area, say, section } from "../kit/screen.js";

const codeField = (label, hint) => ({
  name: "code",
  label,
  kind: "code",
  required: true,
  autocomplete: "one-time-code",
  pattern: "[0-9]{3} ?[0-9]{3}",
  hint,
});

/**
 * `is()` tells whether it is on; `generate()`, `set(secret, code, password)` and `remove(code)` call the API.
 * With `proof`, turning it on needs the password, and turning it off a code. `about` explains it when it is on.
 */
export function ownTwoFactor({ is, generate, set, remove, proof = false, about = t("twofactor.onabout") }) {
  const own = area(async () => {
    const on = await is();
    return section(
      t("twofactor.own"),
      {
        about: on ? about : t("twofactor.offabout"),
        actions: on
          ? button(t("twofactor.off"), turnOff, { kind: "danger" })
          : button(t("twofactor.on"), turnOn, { kind: "main" }),
      },
      facts([[t("twofactor.state"), on ? badge("good", t("twofactor.ison")) : badge("warn", t("twofactor.isoff"))]]),
    );
  });

  async function turnOn() {
    let made;
    try {
      made = await generate();
    } catch (error) {
      return say(error.message, "bad");
    }
    ask({
      title: t("twofactor.on"),
      text: [
        t("twofactor.scan"),
        picture(made.otpauth_str, t("twofactor.picture")),
        t("twofactor.typed"),
        el("div", { class: "secret" }, code(made.secret), copyButton(() => made.secret, t("twofactor.key"))),
      ],
      fields: [
        codeField(t("twofactor.code"), t("twofactor.codehint")),
        proof && { name: "password", label: t("kit.password"), kind: "password", required: true },
      ],
      submit: t("twofactor.on"),
      run: async (v) => {
        await set(made.secret, v.code, v.password);
        say(t("twofactor.nowon"));
        return own.reload;
      },
    });
  }

  function turnOff() {
    ask({
      title: t("twofactor.offtitle"),
      text: t("twofactor.offtext"),
      fields: proof ? [codeField(t("signin.code"), t("twofactor.offhint"))] : [],
      submit: t("twofactor.off"),
      danger: true,
      run: async ({ code: typed }) => {
        await remove(typed);
        say(t("twofactor.nowoff"));
        return own.reload;
      },
    });
  }
  return own;
}
