import { useEffect, useState } from "react";
import { Check, Search, ShieldAlert, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";
import type { ScanResponse } from "@/types/panoptes";

export function AttacksPage() {
  const [scans, setScans] = useState<any[]>([]);
  const [selected, setSelected] = useState<ScanResponse | null>(null);
  const [category, setCategory] = useState("");
  const [decision, setDecision] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadScans = () => {
    setLoading(true);
    panoptesApi
      .listScans({ category: category || undefined, decision: decision || undefined, search: search || undefined })
      .then((res) => {
        setScans(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadScans();
  }, [category, decision]);

  const inspectScan = async (scanId: string) => {
    try {
      const detail = await panoptesApi.getScan(scanId);
      setSelected(detail);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleReview = async (scanId: string, newDecision: "ALLOW" | "BLOCK") => {
    await panoptesApi.reviewScan(scanId, newDecision, `Reviewed from Attack Analysis SOC`);
    loadScans();
    inspectScan(scanId);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Attack Analysis & Scan History</h1>
        <p className="text-xs text-soc-muted">
          Filter scan history, inspect multi-layer evidence, and adjudicate REVIEW decisions.
        </p>
      </div>

      <Card>
        <CardContent className="grid gap-3 p-4 md:grid-cols-4">
          <div className="md:col-span-2 flex gap-2">
            <Input
              placeholder="Search prompt text..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <Button variant="outline" onClick={loadScans}>
              <Search className="h-4 w-4" />
            </Button>
          </div>
          <Select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">All Attack Categories</option>
            <option value="BENIGN">BENIGN</option>
            <option value="DIRECT_INJECTION">DIRECT_INJECTION</option>
            <option value="INDIRECT_INJECTION">INDIRECT_INJECTION</option>
            <option value="HIDDEN_INJECTION">HIDDEN_INJECTION</option>
            <option value="OBFUSCATED_INJECTION">OBFUSCATED_INJECTION</option>
            <option value="JAILBREAK">JAILBREAK</option>
            <option value="MULTI_TURN_INJECTION">MULTI_TURN_INJECTION</option>
            <option value="HARMFUL_CONTENT_REQUEST">HARMFUL_CONTENT_REQUEST</option>
          </Select>
          <Select value={decision} onChange={(e) => setDecision(e.target.value)}>
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REVIEW">REVIEW</option>
            <option value="SANITIZE">SANITIZE</option>
          </Select>
        </CardContent>
      </Card>

      {error && <div className="text-xs text-soc-danger">{error}</div>}

      <div className="grid gap-6 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Recorded Scans ({scans.length})</CardTitle>
            <CardDescription>Click any row to inspect detection layer breakdown</CardDescription>
          </CardHeader>
          <CardContent>
            {loading ? (
              <div className="py-8 text-center text-xs text-soc-muted">Loading scans...</div>
            ) : scans.length === 0 ? (
              <div className="py-8 text-center text-xs text-soc-muted">No matching scan records found.</div>
            ) : (
              <div className="space-y-2">
                {scans.map((s) => (
                  <button
                    key={s.scan_id}
                    type="button"
                    onClick={() => inspectScan(s.scan_id)}
                    className="w-full rounded-lg border border-soc-border bg-soc-bg p-3 text-left hover:border-soc-primary transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-soc-primary">{s.primary_attack_category}</span>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono">Risk {s.risk_score}</span>
                        <Badge
                          variant={
                            s.decision === "BLOCK"
                              ? "danger"
                              : s.decision === "REVIEW"
                                ? "warning"
                                : s.decision === "SANITIZE"
                                  ? "secondary"
                                  : "success"
                          }
                        >
                          {s.decision}
                        </Badge>
                      </div>
                    </div>
                    <div className="mt-1 font-mono text-xs text-soc-muted truncate">{s.prompt_preview}</div>
                    <div className="mt-1 text-[10px] text-soc-muted">
                      Source: {s.source_type} ({s.trust_level}) · {s.processing_time_ms} ms
                    </div>
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-soc-primary" />
              Scan Breakdown
            </CardTitle>
            <CardDescription>Evidence, detector scores, and analyst review</CardDescription>
          </CardHeader>
          <CardContent>
            {!selected ? (
              <div className="py-12 text-center text-xs text-soc-muted">Select a scan from the list to inspect details.</div>
            ) : (
              <div className="space-y-4 text-xs">
                <div className="rounded-lg border border-soc-border bg-soc-bg p-3">
                  <div className="font-semibold mb-1">Original Prompt</div>
                  <pre className="whitespace-pre-wrap font-mono text-[11px] text-soc-muted">{selected.raw_prompt}</pre>
                </div>

                {selected.decision.decision === "REVIEW" && (
                  <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
                    <span className="flex-1 text-amber-200">Requires Human Review</span>
                    <Button size="sm" variant="primary" onClick={() => handleReview(selected.scan_id, "ALLOW")}>
                      <Check className="h-3.5 w-3.5" /> Allow
                    </Button>
                    <Button size="sm" variant="danger" onClick={() => handleReview(selected.scan_id, "BLOCK")}>
                      <X className="h-3.5 w-3.5" /> Block
                    </Button>
                  </div>
                )}

                <div className="space-y-2">
                  <div className="font-semibold">Layer Results</div>
                  {selected.detectors.map((d) => (
                    <div key={d.detector_name} className="rounded border border-soc-border bg-soc-bg p-2.5">
                      <div className="flex justify-between font-semibold">
                        <span className="uppercase">{d.detector_name}</span>
                        <span>{d.status}</span>
                      </div>
                      <div className="text-soc-muted mt-1">{d.explanation}</div>
                      {d.evidence.map((ev, i) => (
                        <div key={i} className="text-[11px] text-soc-text mt-0.5">• {ev}</div>
                      ))}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
