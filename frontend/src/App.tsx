import { Navigate, Route, Routes } from "react-router-dom";
import { SocLayout } from "@/layouts/SocLayout";
import { AttacksPage } from "@/pages/AttacksPage";
import { AuditLogsPage } from "@/pages/AuditLogsPage";
import { ConversationsPage } from "@/pages/ConversationsPage";
import { DatasetsPage } from "@/pages/DatasetsPage";
import { EvaluationPage } from "@/pages/EvaluationPage";
import { ModelsPage } from "@/pages/ModelsPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { ScannerPage } from "@/pages/ScannerPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { ThreatsPage } from "@/pages/ThreatsPage";
import { LoginPage } from "@/pages/LoginPage";
import { useEffect, useState } from "react";

function AuthenticatedApp() {
  return (
    <SocLayout>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/scanner" element={<ScannerPage />} />
        <Route path="/attacks" element={<AttacksPage />} />
        <Route path="/conversations" element={<ConversationsPage />} />
        <Route path="/threats" element={<ThreatsPage />} />
        <Route path="/models" element={<ModelsPage />} />
        <Route path="/evaluation" element={<EvaluationPage />} />
        <Route path="/datasets" element={<DatasetsPage />} />
        <Route path="/audit-logs" element={<AuditLogsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </SocLayout>
  );
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(() => Boolean(localStorage.getItem("panoptes_token")));
  useEffect(() => {
    const syncAuth = () => setAuthenticated(Boolean(localStorage.getItem("panoptes_token")));
    window.addEventListener("panoptes-auth-changed", syncAuth);
    window.addEventListener("storage", syncAuth);
    return () => {
      window.removeEventListener("panoptes-auth-changed", syncAuth);
      window.removeEventListener("storage", syncAuth);
    };
  }, []);

  return (
    <Routes>
      <Route path="/login" element={authenticated ? <Navigate to="/" replace /> : <LoginPage />} />
      <Route path="/*" element={authenticated ? <AuthenticatedApp /> : <Navigate to="/login" replace />} />
    </Routes>
  );
}
