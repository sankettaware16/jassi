import { MutationCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { ApiError, setUnauthorizedHandler } from "./api";
import { ToastProvider } from "./components/toast";
import { ErrorBox, Loading } from "./components/ui";
import { useMe, useSetupStatus } from "./lib/session";
import { Activity } from "./pages/Activity";
import { AllowlistPage } from "./pages/Allowlist";
import { Dashboard } from "./pages/Dashboard";
import { DarkWatchAssets, DarkWatchFindings, DarkWatchOverview } from "./pages/DarkWatch";
import { Destinations } from "./pages/Destinations";
import { IndicatorDetail } from "./pages/IndicatorDetail";
import { Indicators } from "./pages/Indicators";
import { Login } from "./pages/Login";
import { Notifications } from "./pages/Notifications";
import { SettingsPage } from "./pages/Settings";
import { Setup } from "./pages/Setup";
import { Sources } from "./pages/Sources";
import { AppShell } from "./shell/AppShell";
import "./styles.css";

const qc = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (n, e) => !(e instanceof ApiError && [401, 403, 404].includes(e.status)) && n < 2,
      refetchOnWindowFocus: true,
      staleTime: 5_000,
    },
  },
  mutationCache: new MutationCache(),
});

setUnauthorizedHandler(() => {
  qc.setQueryData(["me"], null);
  const p = window.location.pathname;
  if (p !== "/login" && p !== "/setup") window.history.pushState({}, "", `/login?next=${encodeURIComponent(p + window.location.search)}`);
  window.dispatchEvent(new PopStateEvent("popstate"));
});

/** First-run → /setup; no session → /login; otherwise the app. */
function Gate({ children }: { children: ReactNode }) {
  const setup = useSetupStatus();
  const me = useMe();
  const loc = useLocation();
  if (setup.isPending || me.isPending) return <Loading what="Jassi" />;
  if (setup.isError) return <div className="p-6"><ErrorBox error={setup.error} onRetry={() => void setup.refetch()} /></div>;
  if (setup.data.needs_setup) return <Navigate to="/setup" replace />;
  if (!me.data) return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />;
  return <>{children}</>;
}

function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/setup" element={<Setup />} />
      <Route
        element={
          <Gate>
            <AppShell />
          </Gate>
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="indicators" element={<Indicators />} />
        <Route path="indicators/:id" element={<IndicatorDetail />} />
        <Route path="sources" element={<Sources />} />
        <Route path="destinations" element={<Destinations />} />
        <Route path="allowlist" element={<AllowlistPage />} />
        <Route path="darkwatch" element={<DarkWatchOverview />} />
        <Route path="darkwatch/findings" element={<DarkWatchFindings />} />
        <Route path="darkwatch/assets" element={<DarkWatchAssets />} />
        <Route path="notifications" element={<Notifications />} />
        <Route path="activity" element={<Activity />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </ToastProvider>
    </QueryClientProvider>
  </StrictMode>,
);
