import { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select, Textarea } from "@/components/ui/inputs";
import { panoptesApi } from "@/services/api";

export function ThreatsPage() {
  const [threats, setThreats] = useState<any[]>([]);
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [title, setTitle] = useState("");
  const [newCategory, setNewCategory] = useState("DIRECT_INJECTION");
  const [newSeverity, setNewSeverity] = useState("high");
  const [regex, setRegex] = useState("");
  const [example, setExample] = useState("");
  const [indicators, setIndicators] = useState("");
  const [error, setError] = useState<string | null>(null);

  const loadThreats = () => {
    panoptesApi
      .listThreats({ category: category || undefined, severity: severity || undefined, search: search || undefined })
      .then(setThreats)
      .catch((err: Error) => setError(err.message));
  };

  useEffect(() => {
    loadThreats();
  }, [category, severity]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await panoptesApi.createThreat({
        title,
        attack_category: newCategory,
        severity: newSeverity,
        pattern_regex: regex || null,
        example_payload: example,
        indicators: indicators.split(",").map((s) => s.trim()).filter(Boolean),
      });
      setTitle("");
      setRegex("");
      setExample("");
      setIndicators("");
      loadThreats();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const toggleActive = async (t: any) => {
    setError(null);
    try {
      await panoptesApi.updateThreat(t.id, { is_active: !t.is_active });
      loadThreats();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const removeThreat = async (id: string) => {
    if (!window.confirm("Delete this threat signature? This cannot be undone.")) return;
    setError(null);
    try {
      await panoptesApi.deleteThreat(id);
      loadThreats();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Threat Intelligence Repository</h1>
        <p className="text-xs text-soc-muted">
          Locally stored prompt injection signatures and indicators. Curated demonstration entries are explicitly labeled DEMO.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Add Threat Signature</CardTitle>
            <CardDescription>Register a new pattern or indicator for live scan matching</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleAdd} className="space-y-3 text-xs">
              <Input placeholder="Signature title" value={title} onChange={(e) => setTitle(e.target.value)} required />
              <div className="grid grid-cols-2 gap-2">
                <Select value={newCategory} onChange={(e) => setNewCategory(e.target.value)}>
                  <option value="DIRECT_INJECTION">DIRECT_INJECTION</option>
                  <option value="INDIRECT_INJECTION">INDIRECT_INJECTION</option>
                  <option value="HIDDEN_INJECTION">HIDDEN_INJECTION</option>
                  <option value="OBFUSCATED_INJECTION">OBFUSCATED_INJECTION</option>
                  <option value="JAILBREAK">JAILBREAK</option>
                  <option value="HARMFUL_CONTENT_REQUEST">HARMFUL_CONTENT_REQUEST</option>
                </Select>
                <Select value={newSeverity} onChange={(e) => setNewSeverity(e.target.value)}>
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </Select>
              </div>
              <Input placeholder="Optional regex pattern" value={regex} onChange={(e) => setRegex(e.target.value)} className="font-mono" />
              <Textarea rows={3} placeholder="Example payload" value={example} onChange={(e) => setExample(e.target.value)} required className="font-mono" />
              <Input placeholder="Indicators (comma-separated)" value={indicators} onChange={(e) => setIndicators(e.target.value)} />
              {error && <div className="text-soc-danger">{error}</div>}
              <Button type="submit" className="w-full">
                <Plus className="h-4 w-4" /> Add Signature
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Known Attack Patterns ({threats.length})</CardTitle>
            <div className="grid gap-2 pt-2 md:grid-cols-3">
              <Input placeholder="Search..." value={search} onChange={(e) => setSearch(e.target.value)} onKeyDown={(e) => e.key === "Enter" && loadThreats()} />
              <Select value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">All Categories</option>
                <option value="DIRECT_INJECTION">DIRECT_INJECTION</option>
                <option value="INDIRECT_INJECTION">INDIRECT_INJECTION</option>
                <option value="HIDDEN_INJECTION">HIDDEN_INJECTION</option>
                <option value="OBFUSCATED_INJECTION">OBFUSCATED_INJECTION</option>
                <option value="JAILBREAK">JAILBREAK</option>
              </Select>
              <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">All Severities</option>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </Select>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {threats.map((t) => (
              <div key={t.id} className="rounded-lg border border-soc-border bg-soc-bg p-3 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">{t.title}</span>
                    {t.is_demo_data && <Badge variant="outline">DEMO</Badge>}
                    <Badge variant={t.severity === "critical" || t.severity === "high" ? "danger" : "warning"}>{t.severity}</Badge>
                    <Badge variant="primary">{t.attack_category}</Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-soc-muted">Hits: {t.hit_count}</span>
                    <Button size="sm" variant="outline" onClick={() => toggleActive(t)}>
                      {t.is_active ? "Disable" : "Enable"}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => removeThreat(t.id)}>
                      <Trash2 className="h-3.5 w-3.5 text-soc-danger" />
                    </Button>
                  </div>
                </div>
                <pre className="whitespace-pre-wrap font-mono text-[11px] text-soc-muted">{t.example_payload}</pre>
                <div className="text-[10px] text-soc-muted">Source: {t.source}</div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
