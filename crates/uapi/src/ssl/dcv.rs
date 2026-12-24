//! `DCV/…`: whether a certificate authority would accept the account's domains.

use super::*;
use panelkeel_proto::ssl::{HttpCheck, TestFile};
use panelkeel_proto::watch::Step;

pub(super) const DCV: &[(&str, Handler)] = &[
    ("check_domains_via_dns", over_dns),
    ("check_domains_via_http", over_http),
    ("ensure_domains_can_pass_dcv", ensure),
];

/// Documented: in the order of the call.
fn domains(c: &Ctx) -> Result<Vec<String>, Stop> {
    let all = c.params.numbered("domain");
    if all.is_empty() {
        c.params.required("domain")?;
    }
    Ok(all)
}

fn ask(c: &Ctx, file: TestFile) -> Result<Vec<HttpCheck>, Stop> {
    let op = Op::CheckHttp { account: c.user.into(), domains: domains(c)?, file };
    match call(c, op)? {
        Reply::HttpChecks(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn over_http(c: &Ctx) -> Handled {
    let p = c.params;
    let mut file = TestFile::default();
    // One character in each value, or a list as a request body gives it. Undocumented: how a query writes the list.
    let given = p.numbered("dcv_file_allowed_characters");
    if !given.is_empty() {
        let given = match &given[..] {
            [one] if one.starts_with('[') => {
                serde_json::from_str(one).map_err(|_| "“dcv_file_allowed_characters” is not a list.")?
            }
            _ => given,
        };
        if given.iter().any(|c| c.len() != 1) {
            return Err("Each value of “dcv_file_allowed_characters” must be one byte.".into());
        }
        file.characters = given.concat();
    }
    let number = |key: &str| -> Result<Option<usize>, Stop> {
        let read = |v: &str| v.parse().map_err(|_| Stop::from(format!("“{key}” must be a number.")));
        p.get(key).filter(|v| !v.is_empty()).map(read).transpose()
    };
    if let Some(n) = number("dcv_file_random_character_count")? {
        file.count = n;
    }
    if let Some(n) = number("dcv_max_redirects")? {
        file.redirects = n.try_into().unwrap_or(u32::MAX);
    }
    for (key, to) in [
        ("dcv_file_extension", &mut file.extension),
        ("dcv_file_relative_path", &mut file.path),
        ("dcv_user_agent_string", &mut file.agent),
    ] {
        if let Some(v) = p.get(key) {
            *to = v.into();
        }
    }
    let rows = ask(c, file)?.into_iter().map(|d| {
        // The last answer is not a redirect, unless there were too many of them.
        let redirects: Vec<&Step> = d.steps.iter().filter(|s| (300..400).contains(&s.status)).collect();
        json!({
            "failure_reason": d.problem,
            "redirects_count": redirects.len(),
            "redirects": redirects.into_iter().map(step).collect::<Vec<_>>(),
        })
    });
    Ok(json!(rows.collect::<Vec<_>>()))
}

fn step(s: &Step) -> Value {
    json!({
        "url": s.url, "protocol": s.protocol, "status": s.status, "reason": s.reason, "content": s.content,
        "headers": panelkeel_api::object(s.headers.iter().map(|(n, v)| (n.clone(), json!(v)))),
        "success": (200..300).contains(&s.status) as u8,
        // Each is an entry of the list itself.
        "redirects": [],
    })
}

fn ensure(c: &Ctx) -> Handled {
    Ok(ask(c, TestFile::default())?.into_iter().map(|d| json!(d.problem)).collect())
}

fn over_dns(c: &Ctx) -> Handled {
    let Reply::DnsChecks(all) = call(c, Op::CheckDns { account: c.user.into(), domains: domains(c)? })? else {
        return Err(unexpected());
    };
    let rows = all.into_iter().map(|d| {
        json!({
            "domain": d.domain, "zone": d.zone, "dcv_string": d.expected, "query_results": d.found,
            "succeeded": d.problem.is_none() as u8, "failure_reason": d.problem.unwrap_or_default(),
        })
    });
    Ok(json!(rows.collect::<Vec<_>>()))
}
