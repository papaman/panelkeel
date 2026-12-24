import { uapi } from "../kit/api.js";
import { section, show } from "../kit/screen.js";
import { zoneChoice } from "../shared/zone-choice.js";
import { zoneEditor } from "../shared/zone-editor.js";

show(
  zoneChoice((zone) => {
    const server = {
      load: () => uapi("DNS/parse_zone", { zone }),
      save: (change) => uapi("DNS/mass_edit_zone", change),
    };
    return section(zone, {}, zoneEditor(zone, server));
  }),
);
