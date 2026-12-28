use crate::diff::PreflightReport;

/// Escapes special HTML characters so adversarial prompts/IDs cannot inject markup.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a standalone, dependency-free HTML drift verification report.
pub fn render_html_report(report: &PreflightReport) -> String {
    let status_label = if report.passed { "PASSED" } else { "FAILED" };
    let status_class = if report.passed { "pass" } else { "fail" };

    let mut rows = String::new();
    for case in &report.cases {
        let case_status = if !case.schema_broken && !case.tool_drifted {
            "PASS"
        } else {
            "DRIFT"
        };
        let row_class = if case_status == "PASS" { "ok" } else { "err" };
        let details = case.details.as_deref().unwrap_or("-");
        rows.push_str(&format!(
            "<tr class=\"{row_class}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&case.case_id),
            case_status,
            case.schema_broken,
            case.tool_drifted,
            html_escape(details),
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ahv Preflight Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
  .badge {{ display: inline-block; padding: 0.25rem 0.75rem; border-radius: 6px; font-weight: 700; }}
  .pass {{ background: #14532d; color: #86efac; }}
  .fail {{ background: #7f1d1d; color: #fca5a5; }}
  .metrics {{ display: flex; gap: 1.5rem; margin: 1rem 0 1.5rem; }}
  .card {{ background: #1e293b; padding: 0.9rem 1.2rem; border-radius: 8px; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; }}
  th, td {{ padding: 0.6rem 0.8rem; border-bottom: 1px solid #334155; text-align: left; font-size: 0.9rem; }}
  tr.err td {{ background: #3b1419; }}
</style>
</head>
<body>
  <h1>ahv Preflight Drift Report <span class="badge {status_class}">{status_label}</span></h1>
  <div class="metrics">
    <div class="card">Total Cases: <strong>{}</strong></div>
    <div class="card">Schema Errors: <strong>{}</strong> ({:.2}% &le; {:.2}%)</div>
    <div class="card">Tool Drifts: <strong>{}</strong> ({:.2}% &le; {:.2}%)</div>
  </div>
  <table>
    <thead><tr><th>Case ID</th><th>Status</th><th>Schema Broken</th><th>Tool Drifted</th><th>Details</th></tr></thead>
    <tbody>
{rows}    </tbody>
  </table>
</body>
</html>
"#,
        report.total_cases,
        report.schema_errors,
        report.schema_error_percent,
        report.max_schema_error_percent,
        report.tool_drifts,
        report.tool_drift_percent,
        report.max_tool_drift_percent,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::CaseDiff;

    #[test]
    fn escapes_html_injection_in_case_details() {
        let report = PreflightReport::from_diffs(
            vec![CaseDiff {
                case_id: "<script>alert(1)</script>".to_string(),
                schema_broken: true,
                tool_drifted: false,
                details: Some("bad <b>\"tag\"</b> & 'quote'".to_string()),
            }],
            2.0,
            0.5,
        );
        let html = render_html_report(&report);
        assert!(html.contains("FAILED"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&amp; &#39;quote&#39;"));
    }

    #[test]
    fn renders_passed_badge() {
        let report = PreflightReport::from_diffs(
            vec![CaseDiff {
                case_id: "ok-1".to_string(),
                schema_broken: false,
                tool_drifted: false,
                details: None,
            }],
            2.0,
            0.5,
        );
        let html = render_html_report(&report);
        assert!(html.contains("PASSED"));
        assert!(html.contains("ok-1"));
    }
}
