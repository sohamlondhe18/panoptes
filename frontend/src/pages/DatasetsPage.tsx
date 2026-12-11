import { useEffect, useState } from "react";
import { Trash2, Upload } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";

export function DatasetsPage() {
  const [datasets, setDatasets] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [preview, setPreview] = useState<any>(null);
  const [labelFilter, setLabelFilter] = useState("");
  const [splitFilter, setSplitFilter] = useState("");
  const [uploadName, setUploadName] = useState("");
  const [uploadDesc, setUploadDesc] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [hfDatasetId, setHfDatasetId] = useState("deepset/prompt-injections");
  const [hfImporting, setHfImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDatasets = () => {
    setError(null);
    panoptesApi.listDatasets().then((res) => {
      setDatasets(res);
      if (res.length > 0 && !selectedId) {
        setSelectedId(res[0].id);
      }
    }).catch((err: Error) => setError(err.message));
  };

  useEffect(() => {
    loadDatasets();
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    panoptesApi
      .getDatasetSamples(selectedId, { label: labelFilter || undefined, split: splitFilter || undefined })
      .then(setPreview)
      .catch((err: Error) => setError(err.message));
  }, [selectedId, labelFilter, splitFilter]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !uploadName) return;
    setError(null);
    const fd = new FormData();
    fd.append("name", uploadName);
    fd.append("description", uploadDesc);
    fd.append("file", file);
    try {
      await panoptesApi.uploadDataset(fd);
      setUploadName("");
      setUploadDesc("");
      setFile(null);
      loadDatasets();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const removeDataset = async (id: string) => {
    if (!window.confirm("Delete this dataset and its samples? This cannot be undone.")) return;
    setError(null);
    try {
      await panoptesApi.deleteDataset(id);
      if (selectedId === id) {
        setSelectedId(null);
        setPreview(null);
      }
      loadDatasets();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleHfImport = async () => {
    if (!hfDatasetId.trim()) return;
    setHfImporting(true);
    setError(null);
    try {
      await panoptesApi.importHuggingFaceDataset({ dataset_id: hfDatasetId.trim() });
      loadDatasets();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setHfImporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Dataset Management & Validation</h1>
        <p className="text-xs text-soc-muted">
          Upload JSONL, JSON, or CSV prompt datasets with automatic deduplication, label validation, and stratified train/val/test splitting.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Upload Dataset</CardTitle>
            <CardDescription>Supports .jsonl, .json, or .csv with text + primary_label columns</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleUpload} className="space-y-3 text-xs">
              <Input placeholder="Dataset name" value={uploadName} onChange={(e) => setUploadName(e.target.value)} required />
              <Input placeholder="Description (optional)" value={uploadDesc} onChange={(e) => setUploadDesc(e.target.value)} />
              <input
                type="file"
                accept=".jsonl,.json,.csv"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="block w-full text-xs text-soc-muted file:mr-3 file:rounded file:border-0 file:bg-soc-primary file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-950"
                required
              />
              {error && <div className="text-soc-danger">{error}</div>}
              <Button type="submit" className="w-full">
                <Upload className="h-4 w-4" /> Upload & Validate
              </Button>
            </form>
            <div className="mt-5 border-t border-soc-border pt-4 space-y-2 text-xs">
              <div className="font-semibold">Import from Hugging Face Hub</div>
              <Input
                value={hfDatasetId}
                onChange={(e) => setHfDatasetId(e.target.value)}
                placeholder="e.g. deepset/prompt-injections"
                className="font-mono"
              />
              <Button type="button" variant="outline" className="w-full" onClick={handleHfImport} disabled={hfImporting}>
                {hfImporting ? "Importing from HF..." : "Import Hugging Face Dataset"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Registered Datasets ({datasets.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {datasets.length === 0 ? (
              <div className="py-8 text-center text-xs text-soc-muted">
                No datasets registered yet. Upload a dataset on the left or run ml/preprocessing/prepare_dataset.py.
              </div>
            ) : (
              datasets.map((d) => (
                <div
                  key={d.id}
                  onClick={() => setSelectedId(d.id)}
                  className={`cursor-pointer rounded-lg border p-3 text-xs transition-colors ${
                    selectedId === d.id ? "border-soc-primary bg-sky-500/10" : "border-soc-border bg-soc-bg"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold">{d.name}</span>
                      {d.is_demo_dataset && <Badge variant="outline">CURATED RESEARCH SET</Badge>}
                      <Badge variant="primary">{d.total_samples} samples</Badge>
                    </div>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={(e) => {
                        e.stopPropagation();
                        removeDataset(d.id);
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-soc-danger" />
                    </Button>
                  </div>
                  <div className="mt-1 text-soc-muted">
                    Splits: {JSON.stringify(d.split_counts)} · Duplicates removed: {d.validation_report?.duplicates_removed ?? 0}
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      {preview && (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle>Preview: {preview.dataset.name}</CardTitle>
                <CardDescription>Class distribution: {JSON.stringify(preview.dataset.label_counts)}</CardDescription>
              </div>
              <div className="flex gap-2">
                <Select value={labelFilter} onChange={(e) => setLabelFilter(e.target.value)} className="w-48">
                  <option value="">All Labels</option>
                  {Object.keys(preview.dataset.label_counts || {}).map((lbl) => (
                    <option key={lbl} value={lbl}>
                      {lbl}
                    </option>
                  ))}
                </Select>
                <Select value={splitFilter} onChange={(e) => setSplitFilter(e.target.value)} className="w-32">
                  <option value="">All Splits</option>
                  <option value="train">train</option>
                  <option value="val">val</option>
                  <option value="test">test</option>
                </Select>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {preview.samples.map((s: any) => (
              <div key={s.id} className="rounded border border-soc-border bg-soc-bg p-2.5">
                <div className="flex items-center justify-between mb-1">
                  <div className="flex gap-1.5">
                    {s.labels.map((l: string) => (
                      <Badge key={l} variant={l === "BENIGN" ? "success" : "danger"}>
                        {l}
                      </Badge>
                    ))}
                  </div>
                  <span className="font-mono text-soc-muted">
                    {s.split} · {s.source_type}
                  </span>
                </div>
                <div className="font-mono text-[11px]">{s.text}</div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
