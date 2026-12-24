import functions from "../customer-functions.js";
import { el, note, t } from "../kit/dom.js";
import { whole, uapi } from "../kit/api.js";
import { apiShell } from "../kit/api-shell.js";
import { area, section, show } from "../kit/screen.js";

/** The names that both APIs have for the same things, with another word before them. */
const controls = (before) => ({ filter, sort, page, columns }) => ({
  ...(filter && { [`${before}filter`]: 1, [`${before}filter_column`]: filter.column, [`${before}filter_type`]: filter.type, [`${before}filter_term`]: filter.term }),
  ...(sort && { [`${before}sort`]: 1, [`${before}sort_column`]: sort.column, [`${before}sort_method`]: sort.method, [`${before}sort_reverse`]: sort.reverse }),
  ...(page && { [`${before}paginate`]: 1, [`${before}paginate_start`]: page.start, ...(page.size && { [`${before}paginate_size`]: page.size }) }),
  // Undocumented how many letters may follow, so 26 fields are the most.
  ...(columns.length > 0 && { [`${before}columns`]: 1, ...Object.fromEntries(columns.slice(0, 26).map((c, i) => [`${before}columns_${String.fromCharCode(97 + i)}`, c])) }),
});

const place = (path, values) => `${location.origin}${path}?${new URLSearchParams(values)}`.replace(/\?$/, "");

const older = (user, name, values) => {
  const [module, func] = name.split("/");
  return { cpanel_jsonapi_user: user, cpanel_jsonapi_apiversion: 2, cpanel_jsonapi_module: module, cpanel_jsonapi_func: func, ...values };
};

show(
  note("warn", el("strong", {}, t("customer.api-shell.warning")), " ", t("customer.api-shell.warningtext")),
  area(async () => {
    const { user } = await uapi("Variables/get_user_information", { name: "user" });
    return section(t("customer.api-shell.name"), {}, ...apiShell([
      {
        name: t("customer.api-shell.uapi"),
        functions: functions.uapi,
        controls: controls("api."),
        call: (name, values) => whole(`/execute/${name}`, values),
        address: (name, values) => place(`/execute/${name}`, values),
        good: (answer) => answer.status === 1,
      },
      {
        name: t("customer.api-shell.api2"),
        functions: functions.api2,
        columns: true,
        controls: controls("api2_"),
        call: (name, values) => whole("/json-api/cpanel", older(user, name, values)),
        address: (name, values) => place("/json-api/cpanel", older(user, name, values)),
        good: (answer) => answer.cpanelresult?.event?.result === 1,
      },
    ]));
  }),
);
