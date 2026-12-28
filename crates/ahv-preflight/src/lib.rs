pub mod diff;
pub mod report;
pub mod runner;
pub mod trace;

pub use diff::{CaseDiff, ModelResponse, PreflightReport, compare_responses, parse_openai_response};
pub use report::{html_escape, render_html_report};
pub use runner::{PreflightConfig, PreflightRunner};
pub use trace::{GoldenCase, expand_with_aifuzzer, load_golden_suite, parse_golden_jsonl};
