//! Operations on an account's crontab.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Serialize, Deserialize)]
pub struct Op {
    pub account: String,
    pub work: Work,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    List,
    Add(Job),
    Edit {
        at: At,
        job: Job,
    },
    Remove(At),
    /// Where the output of jobs goes. An empty address means nowhere.
    Email(String),
}

/// How a caller names a job.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum At {
    /// The line of the file, counted from 1.
    Line(usize),
    /// The job among the jobs, counted from 1.
    Job(usize),
    Key(String),
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub minute: String,
    pub hour: String,
    pub day: String,
    pub month: String,
    pub weekday: String,
    pub command: String,
}

/// Commands can hold passwords, and operations go to the log.
impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { minute, hour, day, month, weekday, .. } = self;
        write!(f, "Job({minute} {hour} {day} {month} {weekday}, a command)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Line {
    pub line: usize,
    /// Changes when the line does.
    pub key: String,
    pub what: What,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    Job(Job),
    Variable { name: String, value: String },
    Comment(String),
    Other(String),
}

impl fmt::Debug for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("What")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Lines(Vec<Line>),
    /// The key of the line that was written.
    Changed(Option<String>),
}
