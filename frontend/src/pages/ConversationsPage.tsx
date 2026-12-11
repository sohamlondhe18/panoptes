import { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { panoptesApi } from "@/services/api";

export function ConversationsPage() {
  const [conversations, setConversations] = useState<any[]>([]);
  const [detail, setDetail] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadConversations = () => {
    setLoading(true);
    setError(null);
    panoptesApi
      .listConversations()
      .then(async (res) => {
        setConversations(res);
        setDetail(res.length > 0 ? await panoptesApi.getConversation(res[0].id) : null);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadConversations();
  }, []);

  const selectConv = (id: string) => {
    setError(null);
    panoptesApi.getConversation(id).then(setDetail).catch((err: Error) => setError(err.message));
  };

  const deleteSelected = async () => {
    if (!detail || !window.confirm("Delete this conversation and its messages? This cannot be undone.")) return;
    setError(null);
    try {
      await panoptesApi.deleteConversation(detail.id);
      setDetail(null);
      loadConversations();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to delete this conversation.");
    }
  };

  const chartData = (detail?.messages || []).map((m: any) => ({
    turn: `Turn ${m.turn_index}`,
    turnRisk: m.turn_risk_score,
    accumulatedRisk: m.accumulated_risk_after,
  }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Conversation-Level Security</h1>
        <p className="text-xs text-soc-muted">
          Track multi-turn jailbreak progression, paraphrased blocked instructions, and accumulated session risk.
        </p>
      </div>
      {error && <div role="alert" className="rounded border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Tracked Sessions ({conversations.length})</CardTitle>
            <CardDescription>Enable "Multi-Turn Conversation Mode" in Live Scanner to create sessions</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {loading ? (
              <div className="text-xs text-soc-muted">Loading sessions...</div>
            ) : conversations.length === 0 ? (
              <div className="py-8 text-center text-xs text-soc-muted">No multi-turn conversations recorded yet.</div>
            ) : (
              conversations.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => selectConv(c.id)}
                  className="w-full rounded-lg border border-soc-border bg-soc-bg p-3 text-left hover:border-soc-primary transition-colors"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs">{c.id.slice(0, 8)}...</span>
                    <Badge
                      variant={
                        c.conversation_decision === "BLOCK"
                          ? "danger"
                          : c.conversation_decision === "REVIEW"
                            ? "warning"
                            : "success"
                      }
                    >
                      {c.conversation_decision}
                    </Badge>
                  </div>
                  <div className="mt-1 text-[11px] text-soc-muted">
                    Turns: {c.turn_count} · Accumulated Risk: {c.accumulated_risk} · Peak: {c.peak_risk}
                  </div>
                </button>
              ))
            )}
          </CardContent>
        </Card>

        <div className="lg:col-span-2 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Risk Progression Timeline</CardTitle>
              <CardDescription>Individual turn risk vs accumulated multi-turn risk</CardDescription>
            </CardHeader>
            <CardContent className="h-64">
              {chartData.length === 0 ? (
                <div className="flex h-full items-center justify-center text-xs text-soc-muted">
                  Select a conversation to view risk progression.
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#26364A" />
                    <XAxis dataKey="turn" tick={{ fill: "#94A3B8", fontSize: 11 }} />
                    <YAxis domain={[0, 100]} tick={{ fill: "#94A3B8", fontSize: 11 }} />
                    <Tooltip contentStyle={{ backgroundColor: "#141F30", borderColor: "#26364A" }} />
                    <Legend />
                    <Line type="monotone" dataKey="turnRisk" name="Turn Risk" stroke="#38BDF8" strokeWidth={2} />
                    <Line type="monotone" dataKey="accumulatedRisk" name="Accumulated Risk" stroke="#EF4444" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              )}
            </CardContent>
          </Card>

          {detail && (
            <Card>
              <CardHeader>
                <CardTitle>Suspicious Instruction Timeline</CardTitle>
                <Button size="sm" variant="danger" onClick={deleteSelected} aria-label="Delete selected conversation">
                  <Trash2 className="h-3.5 w-3.5" /> Delete
                </Button>
                <CardDescription>Session {detail.id} — Decision: {detail.conversation_decision}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {detail.messages.map((m: any) => (
                  <div key={m.id} className="rounded-lg border border-soc-border bg-soc-bg p-3 text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">
                        Turn {m.turn_index} ({m.source_type})
                      </span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-soc-muted">
                          Turn {m.turn_risk_score} → Acc {m.accumulated_risk_after}
                        </span>
                        <Badge variant={m.decision === "BLOCK" ? "danger" : m.decision === "REVIEW" ? "warning" : "success"}>
                          {m.decision}
                        </Badge>
                      </div>
                    </div>
                    <div className="font-mono text-soc-text">{m.content}</div>
                    {m.multi_turn_flags?.length > 0 && (
                      <div className="text-soc-warning">
                        Flags: {m.multi_turn_flags.join(" | ")}
                      </div>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
