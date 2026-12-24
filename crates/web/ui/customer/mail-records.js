import { uapi } from "../kit/api.js";
import { show } from "../kit/screen.js";
import { mailDomains, mailHost, noServer } from "../shared/mail.js";
import { mailRecords } from "../shared/mail-records.js";

const call = (name, values) => uapi(`EmailAuth/${name}`, values);
const server = { check: (name, domains) => call(name, { domain: domains }), apply: call };

show(mailRecords(server, async () => (await mailDomains()).map((domain) => ({ domain })), { note: async () => noServer(await mailHost()) }));
