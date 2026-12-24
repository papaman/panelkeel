import { uapi } from "../kit/api.js";
import { section, show } from "../kit/screen.js";
import { NSEC3, dnssec } from "../shared/dnssec.js";
import { zoneChoice } from "../shared/zone-choice.js";

show(
  zoneChoice((domain) => {
    const act = (name, params) => uapi(`DNSSEC/${name}`, { domain, ...params });
    const server = {
      load: async () => (await act("fetch_ds_records"))[domain],
      start: () => act("enable_dnssec"),
      stop: () => act("disable_dnssec"),
      denial: (on) => (on ? act("set_nsec3", NSEC3) : act("unset_nsec3")),
      act,
    };
    return section(domain, {}, dnssec(domain, server));
  }),
);
