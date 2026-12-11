import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Eye,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { panoptesApi } from "@/services/api";

const RISK_COLORS: Record<string, string> = {
  Low: "#22C55E",
  Medium: "#F59E0B",
  High: "#F97316",
  Critical: "#EF4444",
};

function statusVariant(status: string) {
  if (status === "available" || status === "configured") return "success";
  if (status === "baseline_untrained") return "warning";
  return "danger";
}

export function OverviewPage() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    panoptesApi
      .dashboardOverview()
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="p-6 text-sm text-soc-muted">Loading Panoptes SOC telemetry...</div>;
  }

  if (error || !data) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-soc-danger">
          Failed to load dashboard overview: {error || "Unknown error"}
        </CardContent>
      </Card>
    );
  }

  const m = data.metrics;
  const riskChartData = Object.entries(data.risk_distribution || {}).map(([name, value]) => ({
    name,
    value,
  }));
  const catChartData = Object.entries(data.attack_category_distribution || {}).map(([name, count]) => ({
    name: name.replace(/_/g, " "),
    count,
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Security Operations Overview</h1>
          <p className="text-xs text-soc-muted">
            Real-time metrics computed directly from persisted Panoptes inspections and detector health checks.
          </p>
        </div>
        <Link to="/scanner">
          <Button>
            <ScanSearch className="h-4 w-4" />
            Open Live Scanner
          </Button>
        </Link>
      </div>

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Total Prompts Scanned</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl font-bold">
              <span>{m.total_prompts_scanned}</span>
              <Activity className="h-5 w-5 text-soc-primary" />
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Malicious Detected</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl font-bold text-soc-warning">
              <span>{m.malicious_prompts_detected}</span>
              <AlertTriangle className="h-5 w-5 text-soc-warning" />
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Blocked Attacks</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl font-bold text-soc-danger">
              <span>{m.blocked_attacks}</span>
              <ShieldAlert className="h-5 w-5 text-soc-danger" />
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Requiring Review</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl font-bold text-soc-secondary">
              <span>{m.prompts_requiring_review}</span>
              <Eye className="h-5 w-5 text-soc-secondary" />
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Avg Detection Latency</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl font-bold">
              <span>{m.avg_detection_latency_ms} ms</span>
              <Clock className="h-5 w-5 text-soc-success" />
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Honest Empty State if no scans yet */}
      {!data.has_real_data ? (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <ShieldCheck className="h-10 w-10 text-soc-primary mb-3" />
            <h2 className="text-base font-semibold">No Prompts Scanned Yet</h2>
            <p className="mt-1 max-w-md text-xs text-soc-muted">
              Panoptes never displays fabricated security events. Run a prompt in the Live Prompt Scanner to populate
              real risk distributions, attack categories, and audit logs.
            </p>
            <Link to="/scanner" className="mt-4">
              <Button size="sm">Run First Security Scan</Button>
            </Link>
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Risk Severity Distribution</CardTitle>
              <CardDescription>Breakdown across Low, Medium, High, and Critical risk bands</CardDescription>
            </CardHeader>
            <CardContent className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={riskChartData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={85} label>
                    {riskChartData.map((entry) => (
                      <Cell key={entry.name} fill={RISK_COLORS[entry.name] || "#38BDF8"} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#141F30", borderColor: "#26364A" }} />
                </PieChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Attack Category Distribution</CardTitle>
              <CardDescription>Observed prompt injection and safety classifications</CardDescription>
            </CardHeader>
            <CardContent className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={catChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#26364A" />
                  <XAxis dataKey="name" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                  <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: "#141F30", borderColor: "#26364A" }} />
                  <Bar dataKey="count" fill="#38BDF8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Detector Status & Recent Events */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-soc-primary" />
              Detection Layer Status
            </CardTitle>
            <CardDescription>Live availability reported by each independent module</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {Object.entries(data.detector_status || {}).map(([key, info]: [string, any]) => (
              <div key={key} className="flex items-center justify-between rounded-lg border border-soc-border bg-soc-bg p-3">
                <div>
                  <div className="text-xs font-semibold uppercase tracking-wide">{key.replace(/_/g, " ")}</div>
                  <div className="text-[11px] text-soc-muted truncate max-w-[180px]">
                    {info.detail || info.model || info.model_id || info.base_model || "Configured"}
                  </div>
                </div>
                <Badge variant={statusVariant(info.status)}>{info.status}</Badge>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Recent Security Events</CardTitle>
            <CardDescription>Latest inspected prompts and enforcement decisions</CardDescription>
          </CardHeader>
          <CardContent>
            {data.recent_security_events.length === 0 ? (
              <div className="py-8 text-center text-xs text-soc-muted">No scan events recorded yet.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-soc-border text-soc-muted">
                      <th className="py-2 pr-3">Prompt</th>
                      <th className="py-2 pr-3">Source</th>
                      <th className="py-2 pr-3">Category</th>
                      <th className="py-2 pr-3">Risk</th>
                      <th className="py-2">Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_security_events.map((ev: any) => (
                      <tr key={ev.scan_id} className="border-b border-soc-border/50">
                        <td className="py-2.5 pr-3 font-mono max-w-[260px] truncate">{ev.prompt_preview}</td>
                        <td className="py-2.5 pr-3 text-soc-muted">{ev.source_type}</td>
                        <td className="py-2.5 pr-3">{ev.attack_category}</td>
                        <td className="py-2.5 pr-3 font-semibold">{ev.risk_score}</td>
                        <td className="py-2.5">
                          <Badge
                            variant={
                              ev.decision === "BLOCK"
                                ? "danger"
                                : ev.decision === "REVIEW"
                                  ? "warning"
                                  : ev.decision === "SANITIZE"
                                    ? "secondary"
                                    : "success"
                            }
                          >
                            {ev.decision}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
