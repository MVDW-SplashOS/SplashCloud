//! The server of SplashOS: accounts, and the Store for the website.

pub mod accounts;
pub mod store;
mod web;

pub use web::app;
