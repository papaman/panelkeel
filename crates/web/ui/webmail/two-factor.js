import { t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { area, empty, show } from "../kit/screen.js";
import { ownTwoFactor } from "../shared/two-factor.js";

const profile = () => uapi("PanelKeelWebmail/get_profile");

show(
  area(async () => {
    const me = await profile();
    if (!me.two_factor_possible && !me.two_factor) return empty(t("webmail.two-factor.impossible"));
    return ownTwoFactor({
      is: async () => (await profile()).two_factor === 1,
      generate: () => uapi("PanelKeelWebmail/generate_two_factor"),
      set: (secret, code, password) => uapi("PanelKeelWebmail/enable_two_factor", { secret, code, password }),
      remove: (code) => uapi("PanelKeelWebmail/disable_two_factor", { code }),
      proof: true,
      about: t("webmail.two-factor.onabout"),
    });
  }),
);
