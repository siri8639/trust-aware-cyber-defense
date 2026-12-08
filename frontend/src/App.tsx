import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import { LiveEventsProvider } from "./auth/LiveEvents";
import Layout from "./components/Layout";
import Agents from "./pages/Agents";
import Dashboard from "./pages/Dashboard";
import Detection from "./pages/Detection";
import Graph from "./pages/Graph";
import Incidents from "./pages/Incidents";
import Intel from "./pages/Intel";
import Login from "./pages/Login";
import Monitoring from "./pages/Monitoring";
import Reports from "./pages/Reports";
import Response from "./pages/Response";
import Settings from "./pages/Settings";
import Trust from "./pages/Trust";

function Protected() {
  const { user, loading } = useAuth();
  if (loading) return <p className="p-6 text-slate-400">Loading…</p>;
  if (!user) return <Navigate to="/login" replace />;
  return (
    <LiveEventsProvider enabled>
      <Layout />
    </LiveEventsProvider>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<Protected />}>
            <Route index element={<Dashboard />} />
            <Route path="monitoring" element={<Monitoring />} />
            <Route path="detection" element={<Detection />} />
            <Route path="intel" element={<Intel />} />
            <Route path="trust" element={<Trust />} />
            <Route path="incidents" element={<Incidents />} />
            <Route path="response" element={<Response />} />
            <Route path="graph" element={<Graph />} />
            <Route path="reports" element={<Reports />} />
            <Route path="agents" element={<Agents />} />
            <Route path="settings" element={<Settings />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
