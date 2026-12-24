//! Operations on PostgreSQL databases and their users.

use crate::Secret;
use serde::{Deserialize, Serialize};

pub use crate::db::{Database, DatabaseUser};

/// In every customer operation `account` is the account that must own what is named.
/// Operations with an optional account are for administrators, who may leave it out.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Every database and database user the panel manages. For administrators.
    Everything,
    Restrictions {
        account: String,
    },
    /// Databases with their sizes.
    Databases {
        account: String,
    },
    Users {
        account: String,
    },
    CreateDatabase {
        account: String,
        name: String,
    },
    DeleteDatabase {
        account: String,
        name: String,
    },
    RenameDatabase {
        account: Option<String>,
        from: String,
        to: String,
    },
    CreateUser {
        account: String,
        name: String,
        password: Secret,
    },
    DeleteUser {
        account: String,
        name: String,
    },
    RenameUser {
        account: Option<String>,
        from: String,
        to: String,
        /// Without one, the user keeps the old password.
        password: Option<Secret>,
    },
    SetPassword {
        account: Option<String>,
        name: String,
        password: Secret,
    },
    /// Gives the user everything in the database, or takes it all away.
    Access {
        account: String,
        database: String,
        user: String,
        allowed: bool,
    },
    /// Makes the server match the panel's record again.
    Reapply {
        account: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Everything { databases: Vec<Database>, users: Vec<DatabaseUser> },
    Restrictions { prefix: String, length: u64 },
    Databases(Vec<Database>),
    Users(Vec<DatabaseUser>),
}
