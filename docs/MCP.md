# Troia MCP Server (`troia-mcp`)

**`troia-mcp`** exposes Troia's AppSec engine over the **Model Context Protocol (MCP)** using JSON-RPC 2.0 over `stdio`, allowing AI coding assistants and agents to list authorized assets, run audits, triage findings, retest fixes, and export reports.

## Building `troia-mcp`

```bash
cargo build --release -p troia-mcp
```

The compiled binary will be located at `target/release/troia-mcp`.

## Client Configuration

Add `troia-mcp` to your MCP client configuration (e.g., Claude Desktop, Cursor, or Antigravity):

```json
{
  "mcpServers": {
    "troia": {
      "command": "/path/to/troia-mcp",
      "args": []
    }
  }
}
```

## Available Tools (10)

| Tool | Description | Key Arguments |
| :--- | :--- | :--- |
| `troia_list_assets` | Lists all registered assets (local path, URLs, scan profile). | — |
| `troia_run_scan` | Runs native Troia auditors on an authorized asset and saves results to SQLite. | `asset_id` (required), `profile` (`passive_prod` \| `active_local`) |
| `troia_get_findings` | Lists vulnerabilities and exposures ordered by severity. | `severity`, `status`, `search` |
| `troia_get_evidence` | Returns full details, remediation guidance, and masked technical evidence for a finding. | `finding_id` (required) |
| `troia_update_finding` | Updates triage status (`pending`, `confirmed`, `fixed`, `false_positive`, `accepted_risk`). | `finding_id`, `status` (required) |
| `troia_retest_finding` | Re-runs the audit for a finding's asset and marks it `fixed` automatically if no longer reproducible. | `finding_id` (required) |
| `troia_export_report` | Exports a report in `md`, `html`, or `sarif` format. | `format`, `asset_id` |
| `troia_get_routes` | Lists API and frontend routes discovered for registered assets. | `asset_id` |
| `troia_clear_asset_results` | Clears persisted findings and routes for an asset. | `asset_id` (required) |
| `troia_import_har` | Imports and replays requests from a `.har` capture within the asset's whitelist. | `asset_id`, `har_path` (required) |

## Typical Agent Workflow

1. Call `troia_list_assets` to discover available targets and their `asset_id`.
2. Call `troia_run_scan` with the `asset_id` to audit the target.
3. Call `troia_get_findings` (e.g., `severity: "high"`) to inspect issues.
4. Call `troia_get_evidence` on a specific `finding_id` to get reproduction details.
5. After applying a fix in the codebase, call `troia_retest_finding` to verify remediation.
6. Call `troia_export_report` to generate a Markdown, HTML, or SARIF summary.
