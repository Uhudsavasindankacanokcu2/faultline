pub mod causal;
pub mod diff;
pub mod drain;
pub mod har;
pub mod json;
pub mod mcp;
pub mod parse;
pub mod redact;
pub mod selftest;

#[cfg(test)]
mod tests {
    #[test]
    fn selftest_suite_passes() {
        let count = crate::selftest::run_selftest().expect("faultline selftest failed");
        assert_eq!(count, 18);
    }
}
