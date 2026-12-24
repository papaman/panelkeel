/** A user name from a domain: letters and numbers, not a number first, at most 16. */
export const suggestion = (domain) =>
  domain.toLowerCase().replace(/^www\./, "").split(".")[0].replace(/[^a-z0-9]/g, "").replace(/^[0-9]+/, "").slice(0, 16);
