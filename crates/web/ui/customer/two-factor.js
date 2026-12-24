import { uapi } from "../kit/api.js";
import { show } from "../kit/screen.js";
import { ownTwoFactor } from "../shared/two-factor.js";

show(
  ownTwoFactor({
    is: async () => (await uapi("TwoFactorAuth/get_user_configuration")).is_enabled === 1,
    generate: () => uapi("TwoFactorAuth/generate_user_configuration"),
    set: (secret, code) => uapi("TwoFactorAuth/set_user_configuration", { secret, tfa_token: code }),
    remove: () => uapi("TwoFactorAuth/remove_user_configuration"),
  }),
);
