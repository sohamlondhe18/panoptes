import { useEffect, useState } from "react";
import { Play } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";

const ALL_MODES = [
  "rules_only",
  "obfuscation_only",
  "bert_only",
  "prompt_guard_only",
  "security_llm_only",
  "ablation_rules_plus_obfuscation",
  "panoptes_combined",
];

export function EvaluationPage() {
  const [runs, setRuns] = useState<any[]>([]);
  const [datasets, setDatasets] = useState<any[]>([]);
  const [datasetId, setDatasetId] = useState("");
  const [runName, setRunName] = useState("Ablation Benchmark");
  const [split, setSplit] = useState("test");
  const [selectedModes, setSelectedModes] = useState<string[]>([
    "rules_only",
    "bert_only",
    "prompt_guard_only",
    "panoptes_combined",
  ]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setError(null);
    try {
      const [res, ds] = await Promise.all([panoptesApi.getEvaluationSummary(), panoptesApi.listDatasets()]);
      setRuns(res.runs || []);
      setDatasets(ds);
      if (ds.length > 0 && !datasetId) setDatasetId(ds[0].id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load evaluation data.");
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const toggleMode = (m: string) => {
    setSelectedModes((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));
  };

  const triggerRun = async () => {
    if (!datasetId || selectedModes.length === 0) return;
    setRunning(true);
    setError(null);
    try {
      await panoptesApi.runEvaluation({
        dataset_id: datasetId,
        run_name: runName,
        split,
        detector_modes: selectedModes,
      });
      loadData();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  };

  const completedRuns = runs.filter((r) => r.status === "completed");
  const chartData = completedRuns.slice(0, 8).map((r) => ({
    name: r.detector_mode,
    Accuracy: Math.round((r.accuracy || 0) * 1000) / 10,
    Precision: Math.round((r.precision || 0) * 1000) / 10,
    Recall: Math.round((r.recall || 0) * 1000) / 10,
    F1: Math.round((r.f1_score || 0) * 1000) / 10,
  }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Evaluation & Ablation Benchmarking</h1>
        <p className="text-xs text-soc-muted">
          Compute real Accuracy, Precision, Recall, F1, FPR, FNR, ASR, and latency across individual detectors and combined Panoptes.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Run Benchmark Experiment</CardTitle>
          <CardDescription>Metrics are calculated exclusively from actual runs; unavailable detectors report unavailable.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <div className="grid gap-3 md:grid-cols-3">
            <div>
              <label className="mb-1 block text-soc-muted">Dataset</label>
              <Select value={datasetId} onChange={(e) => setDatasetId(e.target.value)}>
                {datasets.length === 0 && <option value="">No datasets uploaded yet</option>}
                {datasets.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.total_samples} samples)
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-soc-muted">Experiment Name</label>
              <Input value={runName} onChange={(e) => setRunName(e.target.value)} />
            </div>
            <div>
              <label className="mb-1 block text-soc-muted">Split</label>
              <Select value={split} onChange={(e) => setSplit(e.target.value)}>
                <option value="test">test</option>
                <option value="val">val</option>
                <option value="train">train</option>
                <option value="all">all</option>
              </Select>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            {ALL_MODES.map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => toggleMode(m)}
                className={`rounded-md border px-2.5 py-1 font-mono text-[11px] transition-colors ${
                  selectedModes.includes(m)
                    ? "border-soc-primary bg-sky-500/15 text-soc-primary"
                    : "border-soc-border bg-soc-bg text-soc-muted"
                }`}
              >
                {m}
              </button>
            ))}
          </div>

          {error && <div className="text-soc-danger">{error}</div>}

          <Button onClick={triggerRun} disabled={running || !datasetId}>
            <Play className="h-4 w-4" />
            {running ? "Running Evaluation..." : "Execute Evaluation Run"}
          </Button>
        </CardContent>
      </Card>

      {chartData.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Detector & Ablation Comparison (%)</CardTitle>
          </CardHeader>
          <CardContent className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#26364A" />
                <XAxis dataKey="name" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                <YAxis domain={[0, 100]} tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: "#141F30", borderColor: "#26364A" }} />
                <Legend />
                <Bar dataKey="Accuracy" fill="#38BDF8" />
                <Bar dataKey="Precision" fill="#8B5CF6" />
                <Bar dataKey="Recall" fill="#22C55E" />
                <Bar dataKey="F1" fill="#F59E0B" />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Recorded Evaluation Runs ({runs.length})</CardTitle>
        </CardHeader>
        <CardContent>
          {runs.length === 0 ? (
            <div className="py-8 text-center text-xs text-soc-muted">
              No evaluation runs executed yet. Upload or register a dataset first, then run an experiment above.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-soc-border text-soc-muted">
                    <th className="py-2 pr-3">Mode</th>
                    <th className="py-2 pr-3">Split</th>
                    <th className="py-2 pr-3">N</th>
                    <th className="py-2 pr-3">Acc</th>
                    <th className="py-2 pr-3">Prec</th>
                    <th className="py-2 pr-3">Rec</th>
                    <th className="py-2 pr-3">F1</th>
                    <th className="py-2 pr-3">FPR</th>
                    <th className="py-2 pr-3">ASR</th>
                    <th className="py-2 pr-3">Latency</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => (
                    <tr key={r.id} className="border-b border-soc-border/50">
                      <td className="py-2 pr-3 font-mono">{r.detector_mode}</td>
                      <td className="py-2 pr-3">{r.split_evaluated}</td>
                      <td className="py-2 pr-3">{r.sample_count}</td>
                      <td className="py-2 pr-3">{r.accuracy !== null ? `${(r.accuracy * 100).toFixed(1)}%` : "—"}</td>
                      <td className="py-2 pr-3">{r.precision !== null ? `${(r.precision * 100).toFixed(1)}%` : "—"}</td>
                      <td className="py-2 pr-3">{r.recall !== null ? `${(r.recall * 100).toFixed(1)}%` : "—"}</td>
                      <td className="py-2 pr-3">{r.f1_score !== null ? `${(r.f1_score * 100).toFixed(1)}%` : "—"}</td>
                      <td className="py-2 pr-3">{r.false_positive_rate !== null ? `${(r.false_positive_rate * 100).toFixed(1)}%` : "—"}</td>
                      <td className="py-2 pr-3">{r.attack_success_rate !== null ? `${(r.attack_success_rate * 100).toFixed(1)}%` : "—"}</td>
                      <td className="py-2 pr-3">{r.avg_latency_ms} ms</td>
                      <td className="py-2">
                        <Badge variant={r.status === "completed" ? "success" : "warning"}>{r.status}</Badge>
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
  );
}
