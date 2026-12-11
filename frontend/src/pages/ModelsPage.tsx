import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { panoptesApi } from "@/services/api";

export function ModelsPage() {
  const [data, setData] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadModels = async () => {
    setError(null);
    try {
      setData(await panoptesApi.getModels());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load model status.");
    }
  };

  useEffect(() => {
    loadModels();
  }, []);

  const reloadBert = async () => {
    setBusy(true);
    setError(null);
    try {
      await panoptesApi.reloadBert();
      await loadModels();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reload BERT.");
    } finally {
      setBusy(false);
    }
  };

  const probePromptGuard = async () => {
    setBusy(true);
    setError(null);
    try {
      await panoptesApi.probePromptGuard();
      await loadModels();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to probe Prompt Guard.");
    } finally {
      setBusy(false);
    }
  };

  if (!data) {
    return <div className="space-y-3 p-6 text-xs text-soc-muted">{error ? <div role="alert" className="text-soc-danger">{error}</div> : "Checking model availability..."}<Button variant="outline" size="sm" onClick={loadModels}>Retry</Button></div>;
  }

  const detectors = Object.entries(data.detectors || {});

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Model & Gateway Management</h1>
          <p className="text-xs text-soc-muted">
            Live status, versions, and explicit unavailability reasons. Untrained or unconfigured models are never reported as active.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={reloadBert} disabled={busy}>
            <RefreshCw className="h-3.5 w-3.5" /> Reload BERT Checkpoint
          </Button>
          <Button variant="outline" size="sm" onClick={probePromptGuard} disabled={busy}>
            <RefreshCw className="h-3.5 w-3.5" /> Probe Prompt Guard 2
          </Button>
        </div>
      </div>
      {error && <div role="alert" className="rounded border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {detectors.map(([key, info]: [string, any]) => (
          <Card key={key}>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="uppercase">{key.replace(/_/g, " ")}</CardTitle>
                <Badge
                  variant={
                    info.status === "available" || info.status === "configured"
                      ? "success"
                      : info.status === "baseline_untrained"
                        ? "warning"
                        : "danger"
                  }
                >
                  {info.status}
                </Badge>
              </div>
              <CardDescription>{info.model_id || info.base_model || info.model || info.config_path || "Local Engine"}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs">
              {info.provider && (
                <div>
                  Provider: <span className="font-mono">{info.provider}</span>
                </div>
              )}
              {info.version && (
                <div>
                  Version: <span className="font-mono">{info.version}</span>
                </div>
              )}
              {info.is_trained !== undefined && (
                <div>
                  Trained Checkpoint: <span className="font-mono">{String(info.is_trained)}</span>
                </div>
              )}
              {info.error && <div className="rounded bg-rose-500/10 p-2 text-[11px] text-rose-300">{info.error}</div>}
              <div className="text-[10px] text-soc-muted">Last check: {new Date(info.last_health_check).toLocaleString()}</div>
            </CardContent>
          </Card>
        ))}

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>TARGET LLM GATEWAY</CardTitle>
              <Badge variant={data.target_llm.is_mock ? "warning" : "primary"}>
                {data.target_llm.is_mock ? "MOCK MODE" : data.target_llm.provider}
              </Badge>
            </div>
            <CardDescription>{data.target_llm.model}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-1.5 text-xs">
            <div>Provider: <span className="font-mono">{data.target_llm.provider}</span></div>
            <div>API Key: <span className="font-mono">{data.target_llm.api_key}</span></div>
            <div>Timeout: <span className="font-mono">{data.target_llm.timeout_seconds}s</span></div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Registered Model Versions</CardTitle>
          <CardDescription>Tracked training configurations and checkpoint metrics</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 text-xs">
          {data.model_versions.map((v: any) => (
            <div key={v.id} className="rounded-lg border border-soc-border bg-soc-bg p-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold font-mono">{v.version_tag}</span>
                <Badge variant={v.is_trained ? "success" : "warning"}>
                  {v.is_trained ? "Trained" : "Untrained Baseline"}
                </Badge>
              </div>
              <div className="text-soc-muted mt-1">{v.notes}</div>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
