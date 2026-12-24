//! Operations on hooks: programs of the server's owner that run before or
//! after something happens. Only root registers them.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The categories of events with a hook of their own per API function.
pub const FUNCTIONS: &str = "Cpanel";

/// Server functions that are documented events of their own, with their category and event.
/// The others are no events, but what they do can be one.
pub const SERVER_FUNCTIONS: &[(&str, &str, &str)] = &[
    ("modifyacct", "Whostmgr", "Accounts::Modify"),
    ("php_ini_set_content", "Whostmgr", "Lang::PHP::ini_set_content"),
    ("php_ini_set_directives", "Whostmgr", "Lang::PHP::ini_set_directives"),
    ("php_set_system_default_version", "Whostmgr", "Lang::PHP::set_system_default_version"),
    ("php_set_vhost_versions", "Whostmgr", "Lang::PHP::set_vhost_versions"),
    ("modsec_add_rule", "ModSecurity", "ModSecurity::modsec_add_rule"),
    ("modsec_add_vendor", "ModSecurity", "ModSecurity::modsec_add_vendor"),
    ("modsec_assemble_config_text", "ModSecurity", "ModSecurity::modsec_assemble_config_text"),
    ("modsec_batch_settings", "ModSecurity", "ModSecurity::modsec_batch_settings"),
    ("modsec_clone_rule", "ModSecurity", "ModSecurity::modsec_clone_rule"),
    ("modsec_deploy_all_rule_changes", "ModSecurity", "ModSecurity::modsec_deploy_all_rule_changes"),
    ("modsec_deploy_rule_changes", "ModSecurity", "ModSecurity::modsec_deploy_rule_changes"),
    ("modsec_deploy_settings_changes", "ModSecurity", "ModSecurity::modsec_deploy_settings_changes"),
    ("modsec_disable_rule", "ModSecurity", "ModSecurity::modsec_disable_rule"),
    ("modsec_disable_vendor", "ModSecurity", "ModSecurity::modsec_disable_vendor"),
    ("modsec_disable_vendor_configs", "ModSecurity", "ModSecurity::modsec_disable_vendor_configs"),
    ("modsec_disable_vendor_updates", "ModSecurity", "ModSecurity::modsec_disable_vendor_updates"),
    ("modsec_discard_all_rule_changes", "ModSecurity", "ModSecurity::modsec_discard_all_rule_changes"),
    ("modsec_edit_rule", "ModSecurity", "ModSecurity::modsec_edit_rule"),
    ("modsec_enable_vendor", "ModSecurity", "ModSecurity::modsec_enable_vendor"),
    ("modsec_enable_vendor_configs", "ModSecurity", "ModSecurity::modsec_enable_vendor_configs"),
    ("modsec_enable_vendor_updates", "ModSecurity", "ModSecurity::modsec_enable_vendor_updates"),
    ("modsec_make_config_active", "ModSecurity", "ModSecurity::modsec_make_config_active"),
    ("modsec_make_config_inactive", "ModSecurity", "ModSecurity::modsec_make_config_inactive"),
    ("modsec_remove_rule", "ModSecurity", "ModSecurity::modsec_remove_rule"),
    ("modsec_remove_setting", "ModSecurity", "ModSecurity::modsec_remove_setting"),
    ("modsec_remove_vendor", "ModSecurity", "ModSecurity::modsec_remove_vendor"),
    ("modsec_set_config_text", "ModSecurity", "ModSecurity::modsec_set_config_text"),
    ("modsec_set_setting", "ModSecurity", "ModSecurity::modsec_set_setting"),
    ("modsec_undisable_rule", "ModSecurity", "ModSecurity::modsec_undisable_rule"),
    ("modsec_update_vendor", "ModSecurity", "ModSecurity::modsec_update_vendor"),
];

/// Nothing is sent to a hook that is longer than this, because messages have a limit.
pub const MOST_OUTPUT: usize = 700_000;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    List,
    /// Asks a script or a module which hooks it wants.
    Describe {
        kind: Kind,
        /// A path, or the name of a module.
        code: String,
    },
    Add(New),
    Remove {
        id: String,
    },
    Edit {
        id: String,
        changes: Changes,
    },
    /// Gives the hooks the weights 100, 200 and so on, in this order.
    Reorder {
        ids: Vec<String>,
    },
    /// Runs the hooks of an event that did not happen.
    Raise {
        category: String,
        event: String,
        stage: String,
    },
    /// Runs the hooks before an API function of an account.
    Before(Function),
    /// Runs the hooks before one of `SERVER_FUNCTIONS`.
    BeforeServer(ServerFunction),
    /// Runs the hooks after it. The ticket from before stands for the sign-in,
    /// which the function may have ended.
    After {
        ticket: String,
        output: Output,
    },
}

/// What a function answered. Nothing if it was too long to send.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct Output(pub Option<Value>);

impl std::fmt::Debug for Output {
    /// It can hold keys and passwords.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[hidden]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Script,
    /// A subroutine of a Perl module.
    Module,
}

/// A hook to register, as `describe` and the command line give it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    pub category: String,
    pub event: String,
    pub stage: String,
    pub kind: Kind,
    pub hook: String,
    pub check: Option<String>,
    pub rollback: Option<String>,
    pub blocking: bool,
    pub escalate: bool,
    /// Without one, it runs after those that are there.
    pub weight: Option<u32>,
    pub notes: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Changes {
    pub kind: Option<Kind>,
    pub hook: Option<String>,
    /// An empty text removes it.
    pub check: Option<String>,
    /// An empty text removes it.
    pub rollback: Option<String>,
    pub stage: Option<String>,
    pub escalate: Option<bool>,
    pub enabled: Option<bool>,
    pub weight: Option<u32>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hook {
    pub id: String,
    pub category: String,
    pub event: String,
    pub stage: String,
    pub kind: Kind,
    /// A path and its arguments, or a module and its subroutine.
    pub hook: String,
    pub check: Option<String>,
    pub rollback: Option<String>,
    pub blocking: bool,
    /// Runs as root where the event would run it as the account.
    pub escalate: bool,
    pub enabled: bool,
    pub weight: u32,
    pub notes: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Function {
    pub account: String,
    /// API 2 instead of UAPI.
    pub older: bool,
    pub module: String,
    pub function: String,
    pub args: Vec<(String, String)>,
}

impl std::fmt::Debug for Function {
    /// Without the values, which can be passwords.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}::{} for {:?}", self.module.escape_debug(), self.function.escape_debug(), self.account)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFunction {
    pub function: String,
    pub args: Vec<(String, String)>,
}

impl std::fmt::Debug for ServerFunction {
    /// Without the values, which can be long and private.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.function.escape_debug())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Hooks(Vec<Hook>),
    Described(Vec<New>),
    /// What the caller should know about the new hook.
    Added {
        hook: Hook,
        notes: Vec<String>,
    },
    Changed(Hook),
    Ordered(Vec<(String, u32)>),
    Removed,
    /// How many hooks ran.
    Raised {
        hooks: usize,
    },
    /// With a ticket if there are hooks for the end too.
    Begun {
        ticket: Option<String>,
    },
    Ended,
}
