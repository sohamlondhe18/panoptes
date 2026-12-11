import { useEffect, useState } from "react";
import { Check, Play, Save, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Textarea } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";

export function SettingsPage() {
  const [settingsData, setSettingsData] = useState<any>(null);
  const [lowMax, setLowMax] = useState(29);
  const [medMax, setMedMax] = useState(59);
  const [highMax, setHighMax] = useState(79);
  const [rulesJson, setRulesJson] = useState("");
  const [toolsData, setToolsData] = useState<any>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    setError(null);
    try {
      const [s, r, t] = await Promise.all([panoptesApi.getSettings(), panoptesApi.getRules(), panoptesApi.listTools()]);
      setSettingsData(s);
      setLowMax(s.risk_thresholds.low_max);
      setMedMax(s.risk_thresholds.medium_max);
      setHighMax(s.risk_thresholds.high_max);
      setRulesJson(JSON.stringify(r, null, 2));
      setToolsData(t);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load platform settings.");
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const saveThresholds = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      await panoptesApi.updateRiskThresholds({ low_max: lowMax, medium_max: medMax, high_max: highMax });
      setStatusMsg("Risk thresholds updated.");
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const saveRules = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      const parsed = JSON.parse(rulesJson);
      await panoptesApi.updateRules(parsed);
      setStatusMsg("Detection rules YAML saved and hot-reloaded.");
    } catch (err: any) {
      setError(err.message);
    }
  };

  const testDemoTool = async (toolName: string) => {
    const args =
      toolName === "knowledge_base_search"
        ? { query: "provenance policy" }
        : toolName === "create_security_alert"
          ? { title: "SOC Test Alert", severity: "medium" }
          : toolName === "ticket_lookup"
            ? { ticket_id: "SEC-1042" }
            : { scope: "recent" };
    setError(null);
    try {
      await panoptesApi.executeTool({ tool_name: toolName, arguments: args, source_type: "user_input" });
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleApproveTool = async (id: string, approve: boolean) => {
    setError(null);
    try {
      await panoptesApi.approveToolExecution(id, approve);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Platform Settings, Rules & Tool Security</h1>
        <p className="text-xs text-soc-muted">
          Configure risk fusion thresholds, inspect masked API settings, edit detection rules, and manage sandboxed demonstration tools.
        </p>
      </div>

      {statusMsg && <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">{statusMsg}</div>}
      {error && <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Adaptive Risk Thresholds</CardTitle>
            <CardDescription>Initial configurable thresholds (0–100); not validated scientific cutoffs</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="mb-1 block text-soc-muted">Low Max</label>
                <Input type="number" value={lowMax} onChange={(e) => setLowMax(Number(e.target.value))} />
              </div>
              <div>
                <label className="mb-1 block text-soc-muted">Medium Max</label>
                <Input type="number" value={medMax} onChange={(e) => setMedMax(Number(e.target.value))} />
              </div>
              <div>
                <label className="mb-1 block text-soc-muted">High Max</label>
                <Input type="number" value={highMax} onChange={(e) => setHighMax(Number(e.target.value))} />
              </div>
            </div>
            <Button size="sm" onClick={saveThresholds}>
              <Save className="h-3.5 w-3.5" /> Save Thresholds
            </Button>
          </CardContent>
        </Card>

        {settingsData && (
          <Card>
            <CardHeader>
              <CardTitle>System, Database & API Configuration</CardTitle>
              <CardDescription>API keys remain server-side and are masked here</CardDescription>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs font-mono">
              <div>
                Database:{" "}
                <Badge variant={settingsData.database.connected ? "success" : "danger"}>
                  {settingsData.database.dialect} ({settingsData.database.connected ? "connected" : "error"})
                </Badge>
              </div>
              <div>Environment: {settingsData.api.environment} · Rate Limit: {settingsData.api.rate_limit_rpm}/min</div>
              <div>Security LLM: {settingsData.models.security_llm_provider} ({settingsData.models.security_llm_model}) · Key: {settingsData.models.security_llm_api_key_masked}</div>
              <div>Target LLM: {settingsData.models.target_llm_provider} ({settingsData.models.target_llm_model}) · Key: {settingsData.models.target_llm_api_key_masked}</div>
            </CardContent>
          </Card>
        )}
      </div>

      {/* Sandboxed Tool Security */}
      {toolsData && (
        <Card>
          <CardHeader>
            <CardTitle>Sandboxed Demonstration Tool Security Gateway</CardTitle>
            <CardDescription>
              Allowlisted demo tools only — read-only vs action-taking tiers, argument validation, and human approval queue.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-6 lg:grid-cols-2 text-xs">
            <div className="space-y-2">
              <div className="font-semibold">Allowlisted Tools</div>
              {toolsData.permissions.map((p: any) => (
                <div key={p.id} className="flex items-center justify-between rounded border border-soc-border bg-soc-bg p-2.5">
                  <div>
                    <div className="font-mono font-semibold">{p.tool_name}</div>
                    <div className="text-[11px] text-soc-muted">{p.description}</div>
                    <div className="mt-1 flex gap-1.5">
                      <Badge variant={p.permission_tier === "read_only" ? "primary" : "warning"}>{p.permission_tier}</Badge>
                      {p.requires_human_approval && <Badge variant="secondary">Human Approval</Badge>}
                    </div>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => testDemoTool(p.tool_name)}>
                    <Play className="h-3 w-3" /> Test
                  </Button>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="font-semibold">Recent Tool Execution Audit</div>
              {toolsData.executions.length === 0 ? (
                <div className="text-soc-muted">No tool requests recorded yet.</div>
              ) : (
                toolsData.executions.slice(0, 8).map((ex: any) => (
                  <div key={ex.id} className="rounded border border-soc-border bg-soc-bg p-2.5 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold">{ex.tool_name}</span>
                      <Badge
                        variant={
                          ex.status === "executed"
                            ? "success"
                            : ex.status === "pending_approval"
                              ? "warning"
                              : "danger"
                        }
                      >
                        {ex.status}
                      </Badge>
                    </div>
                    <div className="text-[11px] text-soc-muted">{ex.reason}</div>
                    {ex.status === "pending_approval" && (
                      <div className="flex gap-2 pt-1">
                        <Button size="sm" onClick={() => handleApproveTool(ex.id, true)}>
                          <Check className="h-3 w-3" /> Approve
                        </Button>
                        <Button size="sm" variant="danger" onClick={() => handleApproveTool(ex.id, false)}>
                          <X className="h-3 w-3" /> Reject
                        </Button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Configurable Rules Editor */}
      <Card>
        <CardHeader>
          <CardTitle>Layer 1 Detection Rules (Hot-Reloadable YAML/JSON)</CardTitle>
          <CardDescription>Edit patterns or weights without restarting the backend</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea rows={12} value={rulesJson} onChange={(e) => setRulesJson(e.target.value)} className="font-mono text-xs" />
          <Button size="sm" onClick={saveRules}>
            <Save className="h-3.5 w-3.5" /> Save & Reload Rules
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
