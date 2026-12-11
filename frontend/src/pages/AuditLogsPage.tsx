import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";

export function AuditLogsPage() {
  const [logs, setLogs] = useState<any[]>([]);
  const [eventType, setEventType] = useState("");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);

  const loadLogs = () => {
    setError(null);
    panoptesApi
      .listAuditLogs({ event_type: eventType || undefined, severity: severity || undefined, search: search || undefined })
      .then(setLogs)
      .catch((err: Error) => setError(err.message));
  };

  useEffect(() => {
    loadLogs();
  }, [eventType, severity]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Security Audit Logs</h1>
        <p className="text-xs text-soc-muted">
          Chronological record of scan events, human decisions, model errors, tool activity, and administrative changes.
        </p>
      </div>
      {error && <div role="alert" className="rounded border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <Card>
        <CardContent className="grid gap-3 p-4 md:grid-cols-3">
          <Input
            placeholder="Search message or actor..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadLogs()}
          />
          <Select value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">All Event Types</option>
            <option value="scan_event">scan_event</option>
            <option value="decision_event">decision_event</option>
            <option value="model_error">model_error</option>
            <option value="tool_activity">tool_activity</option>
            <option value="output_security">output_security</option>
            <option value="admin_change">admin_change</option>
            <option value="auth_event">auth_event</option>
          </Select>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="info">info</option>
            <option value="warning">warning</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Audit Events ({logs.length})</CardTitle>
          <CardDescription>Secrets and tokens are automatically redacted from logs</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 text-xs">
          {logs.length === 0 ? (
            <div className="py-8 text-center text-soc-muted">No audit logs found.</div>
          ) : (
            logs.map((l) => (
              <div key={l.id} className="rounded-lg border border-soc-border bg-soc-bg p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Badge variant={l.severity === "high" || l.severity === "critical" ? "danger" : l.severity === "warning" ? "warning" : "primary"}>
                      {l.severity}
                    </Badge>
                    <span className="font-mono font-semibold">{l.event_type}</span>
                    <span className="text-soc-muted">by {l.actor}</span>
                  </div>
                  <span className="font-mono text-[10px] text-soc-muted">{new Date(l.created_at).toLocaleString()}</span>
                </div>
                <div className="mt-1 text-soc-text">{l.message}</div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
