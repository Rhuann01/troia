pub mod auditors;
pub mod db;
pub mod models;
pub mod notify;
pub mod orchestrator;
pub mod reports;
pub mod scanners;
pub mod tools;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum TroiaError {
    #[error("Database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("Scan cancelled by user")]
    Cancelled,
}
